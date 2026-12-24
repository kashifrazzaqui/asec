use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use schemars::JsonSchema;
use secrecy::SecretString;
use secrets_audit::{AuditDecision, AuditEntry, AuditFilter, AuditLog, NewAuditEvent};
use secrets_mcp::{McpBrokerBackend, McpRequestAuth, SecretListFilter};
use secrets_policy::evaluate_sign;
use secrets_proxy::broker::{
    BrokerHttpRequest, BrokerHttpResponse, CallerContext, CheckResult, execute_broker_http,
    run_healthcheck,
};
use secrets_proxy::exec::{ExecRequest, ExecResponse, ProxyEnvEndpoints, run_scoped_exec};
use secrets_proxy::mitm::{LocalCa, PlaceholderTable};
use secrets_proxy::render::{RenderExecRequest, RenderExecResponse, run_rendered_exec};
use secrets_proxy::sign::{SignAlgorithm, SignOutput, SignatureEncoding, compute_signature};
use secrets_registry::{
    AccessMode, ExecMode, ExecProfile, LeaseRecord, LeaseSummary, Registry, SecretMeta,
    SecretStatus,
};
use secrets_scrubber::Scrubber;
use secrets_store::{SecretStore, validate_key_name};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use crate::paths::{DaemonConfig, DaemonPaths};
use crate::sidecar::{
    AdminListenerConfig, CloudSessionRecord, CloudSessionSummary, DEFAULT_AUDIT_STREAM_CAPACITY,
    DEFAULT_MAX_SESSION_TTL_SECS, DEFAULT_SESSION_TTL_SECS, DebugResponse, DebugSnapshot,
    RotateSessionSecretRequest, RotateSessionSecretResponse, SeedSessionRequest,
    SeedSessionResponse, SessionError, SidecarConfig, WipeSessionResponse,
    default_allowed_gateway_hosts, format_http_origin, validate_and_prepare_seed_batch,
    validate_session_id,
};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HealthResponse {
    pub status: String,
    #[serde(default)]
    pub mode: String,
    pub version: String,
    pub pid: u32,
    pub started_at: DateTime<Utc>,
    pub panic_locked: bool,
    pub secrets_count: usize,
    pub http_addr: String,
    pub mitm_addr: String,
    pub mcp_endpoint: String,
    pub ca_bundle_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PlaceholderMintResponse {
    pub placeholders: BTreeMap<String, String>,
    pub base_urls: BTreeMap<String, String>,
    pub mitm_proxy_url: String,
    pub ca_bundle_path: String,
}

#[derive(Clone)]
pub struct DaemonState {
    pub paths: DaemonPaths,
    pub cloud_sidecar: bool,
    pub allowed_gateway_hosts: Arc<Vec<String>>,
    pub public_proxy_host: Option<String>,
    pub default_session_ttl_secs: i64,
    pub max_session_ttl_secs: i64,
    pub debug_enabled: Arc<AtomicBool>,
    pub store: SecretStore,
    pub registry: Arc<RwLock<Registry>>,
    pub audit: AuditLog,
    pub audit_tx: broadcast::Sender<AuditEntry>,
    pub placeholders: PlaceholderTable,
    pub ca: Arc<LocalCa>,
    pub panic_locked: Arc<AtomicBool>,
    pub default_tcp_token: String,
    pub admin_bearer_token: Option<SecretString>,
    pub catalog_tx: broadcast::Sender<()>,
    pub http_addr: Arc<RwLock<String>>,
    pub mitm_addr: Arc<RwLock<String>>,
    pub started_at: DateTime<Utc>,
    pub shutdown: CancellationToken,
    pub previous_values: Arc<RwLock<HashMap<String, SecretString>>>,
    pub cloud_sessions: Arc<RwLock<BTreeMap<String, CloudSessionRecord>>>,
    pub upstream_extra_ca_pem: Option<Vec<u8>>,
}

impl DaemonState {
    pub fn load(paths: DaemonPaths) -> anyhow::Result<Self> {
        paths.ensure_dirs()?;
        let cfg = DaemonConfig::load(&paths.config_file).unwrap_or_default();
        let allowed_gateway_hosts = cfg
            .allowed_gateway_hosts
            .filter(|hosts| !hosts.is_empty())
            .unwrap_or_else(default_allowed_gateway_hosts);
        let store = SecretStore::load(&paths.secrets_file)?;
        let mut registry = Registry::load(&paths.registry_file)?;
        // Auto-sync any keys present in ~/.secrets that do not yet have metadata.
        let keys = store.keys();
        let added = registry.sync_keys(&keys);
        if !added.is_empty() && paths.secrets_file.exists() {
            let _ = registry.save();
        }
        let audit = AuditLog::open(&paths.audit_file)?;
        let (audit_tx, _) = broadcast::channel(DEFAULT_AUDIT_STREAM_CAPACITY);
        let audit_tx_cb = audit_tx.clone();
        audit.add_listener(move |entry| {
            let _ = audit_tx_cb.send(entry.clone());
        });
        let ca = Arc::new(LocalCa::load_or_create(&paths.ca_dir)?);
        let default_tcp_token = load_or_create_agent_token(&paths.agent_token_file)?;
        let (catalog_tx, _) = broadcast::channel(64);

        Ok(Self {
            paths,
            cloud_sidecar: false,
            allowed_gateway_hosts: Arc::new(allowed_gateway_hosts),
            public_proxy_host: None,
            default_session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            max_session_ttl_secs: DEFAULT_MAX_SESSION_TTL_SECS,
            debug_enabled: Arc::new(AtomicBool::new(false)),
            store,
            registry: Arc::new(RwLock::new(registry)),
            audit,
            audit_tx,
            placeholders: PlaceholderTable::new(),
            ca,
            panic_locked: Arc::new(AtomicBool::new(false)),
            default_tcp_token,
            admin_bearer_token: None,
            catalog_tx,
            http_addr: Arc::new(RwLock::new(String::new())),
            mitm_addr: Arc::new(RwLock::new(String::new())),
            started_at: Utc::now(),
            shutdown: CancellationToken::new(),
            previous_values: Arc::new(RwLock::new(HashMap::new())),
            cloud_sessions: Arc::new(RwLock::new(BTreeMap::new())),
            upstream_extra_ca_pem: None,
        })
    }

    /// Creates a strictly RAM-only daemon state for `--cloud-sidecar` mode (zero disk reads/writes).
    pub fn in_memory(cfg: &SidecarConfig) -> anyhow::Result<Self> {
        cfg.validate().map_err(|e| anyhow::anyhow!(e))?;
        let store = SecretStore::in_memory();
        let registry = Registry::in_memory();
        let audit = AuditLog::in_memory(cfg.audit_ring_capacity);
        let (audit_tx, _) = broadcast::channel(cfg.audit_stream_capacity);
        let audit_tx_cb = audit_tx.clone();
        audit.add_listener(move |entry| {
            let _ = audit_tx_cb.send(entry.clone());
        });
        let ca = Arc::new(LocalCa::in_memory()?);
        let (catalog_tx, _) = broadcast::channel(64);

        let mut raw_bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut raw_bytes);
        let unused_tcp_token = format!("as_sidecar_disabled_{}", hex::encode(raw_bytes));

        let admin_bearer_token = match &cfg.admin_listener {
            AdminListenerConfig::Tcp { bearer_token, .. } => Some(bearer_token.clone()),
            AdminListenerConfig::Uds(_) => None,
        };

        Ok(Self {
            paths: DaemonPaths::new(
                PathBuf::from(":memory:"),
                PathBuf::from(":memory:"),
                cfg.http_port,
                cfg.mitm_port,
            ),
            cloud_sidecar: true,
            allowed_gateway_hosts: Arc::new(cfg.allowed_gateway_hosts.clone()),
            public_proxy_host: cfg.public_proxy_host.clone(),
            default_session_ttl_secs: cfg.default_session_ttl_secs,
            max_session_ttl_secs: cfg.max_session_ttl_secs,
            debug_enabled: Arc::new(AtomicBool::new(cfg.debug_enabled)),
            store,
            registry: Arc::new(RwLock::new(registry)),
            audit,
            audit_tx,
            placeholders: PlaceholderTable::new(),
            ca,
            panic_locked: Arc::new(AtomicBool::new(false)),
            default_tcp_token: unused_tcp_token,
            admin_bearer_token,
            catalog_tx,
            http_addr: Arc::new(RwLock::new(String::new())),
            mitm_addr: Arc::new(RwLock::new(String::new())),
            started_at: Utc::now(),
            shutdown: CancellationToken::new(),
            previous_values: Arc::new(RwLock::new(HashMap::new())),
            cloud_sessions: Arc::new(RwLock::new(BTreeMap::new())),
            upstream_extra_ca_pem: cfg.upstream_extra_ca_pem.clone(),
        })
    }

    pub fn scrubber(&self) -> Scrubber {
        Scrubber::from_secrets(&self.store.all_for_scrubbing())
    }

    pub fn is_panic_locked(&self) -> bool {
        self.panic_locked.load(Ordering::SeqCst)
    }

    pub fn notify_catalog_changed(&self) {
        let _ = self.catalog_tx.send(());
    }

    pub fn reload_registry_from_disk(&self) -> anyhow::Result<()> {
        if self.cloud_sidecar {
            return Ok(());
        }
        let keys = self.store.keys();
        // Hold registry write lock across disk load so a delayed watcher event cannot
        // overwrite a newer in-memory mutation with a stale snapshot from disk.
        let mut guard = self.registry.write().expect("registry lock poisoned");
        if guard.is_in_memory() {
            return Ok(());
        }
        let mut reg = Registry::load(&self.paths.registry_file)?;
        reg.sync_keys(&keys);
        *guard = reg;
        drop(guard);
        self.notify_catalog_changed();
        Ok(())
    }

    pub fn sync_store_to_registry(&self) {
        let keys = self.store.keys();
        let mut reg = self.registry.write().expect("registry lock poisoned");
        let added = reg.sync_keys(&keys);
        if !added.is_empty() {
            let _ = reg.save();
        }
        drop(reg);
        self.notify_catalog_changed();
    }

    fn advertised_origin(&self, bound_addr: &str) -> String {
        if let Ok(sa) = bound_addr.parse::<SocketAddr>() {
            if let Some(ref pub_host) = self.public_proxy_host {
                return format_http_origin(pub_host, sa.port());
            }
            if sa.ip().is_unspecified() {
                let fallback = self
                    .allowed_gateway_hosts
                    .iter()
                    .find(|h| *h != "0.0.0.0" && *h != "::")
                    .map(String::as_str)
                    .unwrap_or("127.0.0.1");
                return format_http_origin(fallback, sa.port());
            }
            return format_http_origin(&sa.ip().to_string(), sa.port());
        }
        format!("http://{bound_addr}")
    }

    pub fn proxy_endpoints(&self) -> ProxyEnvEndpoints {
        let http = self.http_addr.read().expect("http_addr lock").clone();
        let mitm = self.mitm_addr.read().expect("mitm_addr lock").clone();
        ProxyEnvEndpoints {
            http_api_base: self.advertised_origin(&http),
            mitm_proxy_url: self.advertised_origin(&mitm),
            ca_bundle_path: self.ca.ca_bundle_path().to_path_buf(),
        }
    }

    pub fn health(&self) -> HealthResponse {
        let http = self.http_addr.read().expect("http_addr lock").clone();
        let mitm = self.mitm_addr.read().expect("mitm_addr lock").clone();
        let panic_locked = self.is_panic_locked();
        let status = if self.cloud_sidecar && panic_locked {
            "panic_locked".into()
        } else {
            "ok".into()
        };
        let mode = if self.cloud_sidecar {
            "cloud_sidecar".into()
        } else {
            "local".into()
        };
        HealthResponse {
            status,
            mode,
            version: env!("CARGO_PKG_VERSION").into(),
            pid: std::process::id(),
            started_at: self.started_at,
            panic_locked,
            secrets_count: self.store.len(),
            http_addr: http.clone(),
            mitm_addr: mitm,
            mcp_endpoint: format!("{}/mcp", self.advertised_origin(&http)),
            ca_bundle_path: self.ca.ca_bundle_path().to_string_lossy().into_owned(),
        }
    }

    pub fn resolve_lease(&self, bearer: Option<&str>) -> Result<Option<LeaseRecord>, String> {
        let Some(token) = bearer else {
            if self.cloud_sidecar {
                return Err("missing lease bearer token".into());
            }
            return Ok(None);
        };
        if !self.cloud_sidecar && token == self.default_tcp_token {
            return Ok(None);
        }
        let reg = self.registry.read().expect("registry lock");
        match reg.find_lease_by_token(token) {
            Some(lease) if lease.is_valid() => Ok(Some(lease.clone())),
            Some(lease) if lease.revoked => Err(format!("lease '{}' is revoked", lease.id)),
            Some(lease) => Err(format!("lease '{}' has expired", lease.id)),
            None => Err("invalid bearer token".into()),
        }
    }

    pub fn get_lease_by_id(&self, id: &str) -> Option<LeaseRecord> {
        let reg = self.registry.read().expect("registry lock");
        reg.data.leases.get(id).cloned()
    }

    pub fn is_session_lease_valid(&self, session_id: &str) -> bool {
        if !session_id.starts_with("lease_") {
            return true;
        }
        self.get_lease_by_id(session_id)
            .map(|l| l.is_valid())
            .unwrap_or(false)
    }

    pub fn list_secrets_filtered(
        &self,
        filter: &SecretListFilter,
        lease: Option<&LeaseRecord>,
    ) -> Vec<SecretMeta> {
        let reg = self.registry.read().expect("registry lock");
        let query_lower = filter.query.as_deref().map(|q| q.to_ascii_lowercase());
        reg.data
            .secrets
            .values()
            .filter(|m| self.store.contains(&m.id))
            .filter(|m| {
                if let Some(l) = lease
                    && !l.secrets.is_empty()
                    && !l.secrets.iter().any(|s| s == &m.id)
                {
                    return false;
                }
                true
            })
            .filter(|m| {
                if let Some(ref tag) = filter.tag
                    && !m.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
                {
                    return false;
                }
                if let Some(ref proj) = filter.project
                    && !m.projects.iter().any(|p| p.eq_ignore_ascii_case(proj))
                {
                    return false;
                }
                if let Some(ref q) = query_lower {
                    let hay = format!(
                        "{} {} {} {} {}",
                        m.id,
                        m.provider,
                        m.description,
                        m.tags.join(" "),
                        m.binding.allowed_hosts.join(" ")
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(q) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect()
    }

    pub fn get_secret_meta(&self, id: &str, lease: Option<&LeaseRecord>) -> Option<SecretMeta> {
        if let Some(l) = lease
            && !l.secrets.is_empty()
            && !l.secrets.iter().any(|s| s == id)
        {
            return None;
        }
        let reg = self.registry.read().expect("registry lock");
        reg.data.secrets.get(id).cloned()
    }

    pub fn list_profiles(&self) -> Vec<ExecProfile> {
        self.list_profiles_filtered(None)
    }

    pub fn list_profiles_filtered(&self, lease: Option<&LeaseRecord>) -> Vec<ExecProfile> {
        let reg = self.registry.read().expect("registry lock");
        reg.data
            .profiles
            .values()
            .filter(|p| {
                if let Some(l) = lease
                    && !l.secrets.is_empty()
                {
                    return p
                        .secrets
                        .iter()
                        .chain(p.env_map.values())
                        .all(|sid| l.secrets.iter().any(|allowed| allowed == sid));
                }
                true
            })
            .cloned()
            .collect()
    }

    pub fn all_secret_metas(&self) -> BTreeMap<String, SecretMeta> {
        let reg = self.registry.read().expect("registry lock");
        reg.data.secrets.clone()
    }

    pub fn mint_placeholders_for_env(
        &self,
        secret_ids: &[String],
        lease: Option<&LeaseRecord>,
        caller: &CallerContext,
    ) -> Result<PlaceholderMintResponse, String> {
        if self.is_panic_locked() {
            return Err("daemon is locked by panic killswitch".into());
        }
        let metas = self.all_secret_metas();
        let ep = self.proxy_endpoints();
        let mut placeholders = BTreeMap::new();
        let mut base_urls = BTreeMap::new();

        for sid in secret_ids {
            let meta = metas
                .get(sid)
                .ok_or_else(|| format!("secret '{sid}' not found"))?;
            if let Some(l) = lease
                && !l.secrets.is_empty()
                && !l.secrets.iter().any(|s| s == sid)
            {
                return Err(format!("secret '{sid}' is not in lease scope"));
            }
            if meta.lifecycle.status == SecretStatus::Disabled
                || meta.lifecycle.status == SecretStatus::Revoked
            {
                return Err(format!("secret '{sid}' is not active"));
            }
            if meta.binding.allowed_hosts.is_empty() {
                return Err(format!(
                    "secret '{sid}' has no allowed_hosts configured for proxy mode"
                ));
            }
            let ph = self.placeholders.mint(
                sid,
                meta.binding.allowed_hosts.clone(),
                caller.session_id.clone(),
                caller.caller.clone(),
                Duration::hours(2),
            );
            placeholders.insert(sid.clone(), ph);
            if let Some(ref env_name) = meta.binding.base_url_env {
                base_urls.insert(
                    env_name.clone(),
                    format!(
                        "{}/v1/proxy/{}",
                        ep.http_api_base.trim_end_matches('/'),
                        sid
                    ),
                );
            }
        }

        Ok(PlaceholderMintResponse {
            placeholders,
            base_urls,
            mitm_proxy_url: ep.mitm_proxy_url,
            ca_bundle_path: ep.ca_bundle_path.to_string_lossy().into_owned(),
        })
    }

    pub fn sign_for_caller(
        &self,
        secret_id: &str,
        algorithm: SignAlgorithm,
        encoding: SignatureEncoding,
        payload: &str,
        lease: Option<&LeaseRecord>,
        caller: &CallerContext,
    ) -> Result<SignOutput, String> {
        let meta = self
            .get_secret_meta(secret_id, lease)
            .ok_or_else(|| format!("secret '{secret_id}' not found"))?;
        let decision = evaluate_sign(&meta, lease, self.is_panic_locked());
        if !decision.allowed {
            let _ = self.audit.record(NewAuditEvent {
                session_id: caller.session_id.clone(),
                caller: caller.caller.clone(),
                pid: caller.pid,
                secret_id: Some(secret_id.to_string()),
                action: "sign".into(),
                target_host: None,
                method: Some(format!("{algorithm:?}")),
                path: None,
                decision: AuditDecision::Deny,
                reason: decision.reason.clone(),
                status_code: None,
                scrubbed_count: 0,
                latency_ms: 0,
            });
            return Err(decision.reason);
        }
        let secret = self
            .store
            .get(secret_id)
            .ok_or_else(|| format!("secret '{secret_id}' missing from ~/.secrets"))?;
        let out = compute_signature(&secret, algorithm, encoding, payload.as_bytes())
            .map_err(|e| e.to_string())?;
        let _ = self.audit.record(NewAuditEvent {
            session_id: caller.session_id.clone(),
            caller: caller.caller.clone(),
            pid: caller.pid,
            secret_id: Some(secret_id.to_string()),
            action: "sign".into(),
            target_host: None,
            method: Some(format!("{algorithm:?}")),
            path: None,
            decision: AuditDecision::Allow,
            reason: "signed payload blindly".into(),
            status_code: None,
            scrubbed_count: 0,
            latency_ms: 0,
        });
        Ok(out)
    }

    pub async fn exec_for_caller(
        &self,
        req: &ExecRequest,
        lease: Option<&LeaseRecord>,
        caller: &CallerContext,
    ) -> Result<ExecResponse, String> {
        let mut effective_req = req.clone();
        if let Some(ref profile_name) = req.profile {
            let profile = {
                let reg = self.registry.read().expect("registry lock");
                reg.data
                    .profiles
                    .get(profile_name)
                    .cloned()
                    .ok_or_else(|| format!("profile '{profile_name}' not found in registry.toml"))?
            };
            if effective_req.command.is_empty() {
                return Err("command must not be empty".into());
            }
            if !profile.allowed_commands.is_empty() {
                let bin = Path::new(&effective_req.command[0])
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&effective_req.command[0]);
                if !profile
                    .allowed_commands
                    .iter()
                    .any(|c| c == bin || c == &effective_req.command[0])
                {
                    let reason = format!(
                        "command '{bin}' is not allowed in profile '{profile_name}' (allowed: {})",
                        profile.allowed_commands.join(", ")
                    );
                    let _ = self.audit.record(NewAuditEvent {
                        session_id: caller.session_id.clone(),
                        caller: caller.caller.clone(),
                        pid: caller.pid,
                        secret_id: profile.secrets.first().cloned(),
                        action: "exec_profile".into(),
                        target_host: None,
                        method: Some(effective_req.command[0].clone()),
                        path: Some(profile_name.clone()),
                        decision: AuditDecision::Deny,
                        reason: reason.clone(),
                        status_code: None,
                        scrubbed_count: 0,
                        latency_ms: 0,
                    });
                    return Err(format!("policy denied: {reason}"));
                }
            }
            for s in profile.secrets {
                if !effective_req.secrets.contains(&s) {
                    effective_req.secrets.push(s);
                }
            }
            for (k, v) in profile.env_map {
                effective_req.env_map.entry(k).or_insert(v);
            }
            if effective_req.mode == ExecMode::Auto {
                effective_req.mode = profile.mode;
            }
        }

        let metas = self.all_secret_metas();
        let scrubber = self.scrubber();
        let ep = self.proxy_endpoints();
        run_scoped_exec(
            &effective_req,
            &metas,
            &self.store,
            &scrubber,
            &self.audit,
            &self.placeholders,
            Some(&ep),
            lease,
            self.is_panic_locked(),
            caller,
        )
        .await
        .map_err(|e| e.to_string())
    }

    pub async fn render_for_caller(
        &self,
        req: &RenderExecRequest,
        lease: Option<&LeaseRecord>,
        caller: &CallerContext,
    ) -> Result<RenderExecResponse, String> {
        let metas = self.all_secret_metas();
        let scrubber = self.scrubber();
        run_rendered_exec(
            req,
            &metas,
            &self.store,
            &scrubber,
            &self.audit,
            lease,
            self.is_panic_locked(),
            caller,
        )
        .await
        .map_err(|e| e.to_string())
    }

    pub async fn http_for_caller(
        &self,
        req: &BrokerHttpRequest,
        lease: Option<&LeaseRecord>,
        caller: &CallerContext,
    ) -> Result<BrokerHttpResponse, String> {
        let metas = self.all_secret_metas();
        let primary = metas
            .get(&req.secret_id)
            .ok_or_else(|| format!("secret '{}' not found", req.secret_id))?;
        let scrubber = self.scrubber();
        execute_broker_http(
            req,
            primary,
            &metas,
            &self.store,
            &scrubber,
            &self.audit,
            lease,
            self.is_panic_locked(),
            caller,
            self.upstream_extra_ca_pem.as_deref(),
        )
        .await
        .map_err(|e| e.to_string())
    }

    pub async fn check_for_caller(
        &self,
        secret_id: Option<&str>,
        lease: Option<&LeaseRecord>,
        caller: &CallerContext,
    ) -> Result<Vec<CheckResult>, String> {
        let targets: Vec<SecretMeta> = match secret_id {
            Some(id) => {
                let meta = self
                    .get_secret_meta(id, lease)
                    .ok_or_else(|| format!("secret '{id}' not found"))?;
                vec![meta]
            }
            None => self
                .list_secrets_filtered(&SecretListFilter::default(), lease)
                .into_iter()
                .filter(|m| m.healthcheck.is_some())
                .collect(),
        };

        let scrubber = self.scrubber();
        let mut results = Vec::new();
        for meta in targets {
            let res = run_healthcheck(
                &meta,
                &self.store,
                &scrubber,
                &self.audit,
                lease,
                self.is_panic_locked(),
                caller,
                self.upstream_extra_ca_pem.as_deref(),
            )
            .await;
            results.push(res);
        }
        Ok(results)
    }

    pub fn panic_lock(&self) -> usize {
        self.panic_locked.store(true, Ordering::SeqCst);
        self.placeholders.revoke_all();
        let mut reg = self.registry.write().expect("registry lock");
        let mut revoked_count = 0usize;
        for lease in reg.data.leases.values_mut() {
            if !lease.revoked {
                lease.revoked = true;
                revoked_count += 1;
            }
        }
        let _ = reg.save();
        drop(reg);
        let _ = self.audit.record(NewAuditEvent {
            session_id: "admin".into(),
            caller: "admin".into(),
            pid: Some(std::process::id()),
            secret_id: None,
            action: "panic".into(),
            target_host: None,
            method: None,
            path: None,
            decision: AuditDecision::Allow,
            reason: format!("panic killswitch activated; revoked {revoked_count} leases"),
            status_code: None,
            scrubbed_count: 0,
            latency_ms: 0,
        });
        revoked_count
    }

    pub fn unpanic(&self) {
        self.panic_locked.store(false, Ordering::SeqCst);
        let _ = self.audit.record(NewAuditEvent {
            session_id: "admin".into(),
            caller: "admin".into(),
            pid: Some(std::process::id()),
            secret_id: None,
            action: "unpanic".into(),
            target_host: None,
            method: None,
            path: None,
            decision: AuditDecision::Allow,
            reason: "daemon unlocked by admin".into(),
            status_code: None,
            scrubbed_count: 0,
            latency_ms: 0,
        });
    }

    pub fn mint_lease(
        &self,
        caller: String,
        project: Option<String>,
        secrets: Vec<String>,
        allowed_modes: Vec<AccessMode>,
        ttl_secs: i64,
    ) -> Result<(LeaseSummary, String), String> {
        let (record, raw_token) = LeaseRecord::mint(
            caller,
            project,
            secrets,
            allowed_modes,
            Duration::seconds(ttl_secs.max(60)),
        );
        let summary = record.sanitized();
        let mut reg = self.registry.write().expect("registry lock");
        reg.data.leases.insert(record.id.clone(), record);
        reg.save().map_err(|e| e.to_string())?;
        Ok((summary, raw_token))
    }

    // ---------- Cloud Session Porcelain (Atomic Seed / Live Rotate / Wipe / Debug) ----------

    /// Atomically validates and seeds an ephemeral cloud session into RAM with full rollback
    /// on any validation or commit error. Never returns raw secret values.
    pub fn seed_session(
        &self,
        req: SeedSessionRequest,
    ) -> Result<SeedSessionResponse, SessionError> {
        if self.is_panic_locked() {
            return Err(SessionError::PanicLocked(
                "daemon is locked by panic killswitch".into(),
            ));
        }

        // Reap expired sessions first so expired secrets do not block fresh sessions.
        let _ = self.reap_expired_sessions();

        let session_id = match req.session_id {
            Some(id) => {
                validate_session_id(&id)?;
                id
            }
            None => {
                let mut raw = [0u8; 8];
                rand::rng().fill_bytes(&mut raw);
                format!("sess_{}", hex::encode(raw))
            }
        };

        let ttl_secs = req.ttl_secs.unwrap_or(self.default_session_ttl_secs);
        if ttl_secs < 60 || ttl_secs > self.max_session_ttl_secs {
            return Err(SessionError::BadRequest(format!(
                "ttl_secs ({ttl_secs}) must be within 60..={}",
                self.max_session_ttl_secs
            )));
        }

        let prepared = validate_and_prepare_seed_batch(&req.secrets)?;
        let pairs = prepared.pairs;
        let metas = prepared.metas;
        let secret_ids: Vec<String> = pairs.iter().map(|(id, _)| id.clone()).collect();

        // Lock order: cloud_sessions -> registry -> store -> placeholders -> previous_values.
        let (
            lease_id,
            lease_token,
            expires_at,
            placeholders,
            base_urls,
            proxy_urls,
            mitm_proxy_url,
        ) = {
            let mut sessions = self
                .cloud_sessions
                .write()
                .expect("cloud_sessions write lock poisoned");

            if sessions.contains_key(&session_id) {
                return Err(SessionError::Conflict(format!(
                    "session '{session_id}' is already active"
                )));
            }
            for id in &secret_ids {
                if self.store.contains(id) {
                    return Err(SessionError::Conflict(format!(
                        "secret '{id}' is already present in store; wipe its session or rotate it instead"
                    )));
                }
            }

            // Step 1: Commit all secret values atomically into store.
            self.store
                .set_batch(&pairs)
                .map_err(|e| SessionError::BadRequest(e.to_string()))?;

            // Step 2: Insert metadata + scoped lease atomically; roll back store on any error.
            let ttl = Duration::seconds(ttl_secs);
            let (lease_record, lease_token) = LeaseRecord::mint(
                req.caller.clone(),
                req.project.clone(),
                secret_ids.clone(),
                req.allowed_modes.clone(),
                ttl,
            );
            let lease_id = lease_record.id.clone();
            let created_at = lease_record.created_at;
            let expires_at = lease_record.expires_at;

            {
                let mut reg = self.registry.write().expect("registry lock");
                for meta in &metas {
                    reg.data.secrets.insert(meta.id.clone(), meta.clone());
                }
                reg.data.leases.insert(lease_id.clone(), lease_record);
                if let Err(err) = reg.save() {
                    reg.data.leases.remove(&lease_id);
                    for id in &secret_ids {
                        reg.data.secrets.remove(id);
                    }
                    drop(reg);
                    let _ = self.store.remove_many(&secret_ids);
                    return Err(SessionError::Internal(format!(
                        "failed to persist seeded session registry state: {err}"
                    )));
                }
            }

            // Step 3: Mint session-bound `as_ph_...` placeholders tied to `lease_id`.
            let ep = self.proxy_endpoints();
            let http_base = ep.http_api_base.trim_end_matches('/');
            let mut placeholders = BTreeMap::new();
            let mut base_urls = BTreeMap::new();
            let mut proxy_urls = BTreeMap::new();

            for meta in &metas {
                let ph = self.placeholders.mint(
                    &meta.id,
                    meta.binding.allowed_hosts.clone(),
                    lease_id.clone(),
                    req.caller.clone(),
                    ttl,
                );
                let proxy_url = format!("{http_base}/v1/proxy/{}", meta.id);
                placeholders.insert(meta.id.clone(), ph);
                proxy_urls.insert(meta.id.clone(), proxy_url.clone());
                if let Some(ref env_name) = meta.binding.base_url_env {
                    base_urls.insert(env_name.clone(), proxy_url);
                }
            }

            sessions.insert(
                session_id.clone(),
                CloudSessionRecord {
                    session_id: session_id.clone(),
                    caller: req.caller.clone(),
                    project: req.project.clone(),
                    lease_id: lease_id.clone(),
                    secret_ids: secret_ids.clone(),
                    created_at,
                    expires_at,
                },
            );

            (
                lease_id,
                lease_token,
                expires_at,
                placeholders,
                base_urls,
                proxy_urls,
                ep.mitm_proxy_url,
            )
        };

        self.notify_catalog_changed();
        let _ = self.audit.record(NewAuditEvent {
            session_id: session_id.clone(),
            caller: "admin".into(),
            pid: Some(std::process::id()),
            secret_id: None,
            action: "cloud_session_seed".into(),
            target_host: None,
            method: Some("POST".into()),
            path: Some("/admin/v1/sessions".into()),
            decision: AuditDecision::Allow,
            reason: format!(
                "seeded {} secret(s) under lease '{}': {}",
                secret_ids.len(),
                lease_id,
                secret_ids.join(", ")
            ),
            status_code: Some(200),
            scrubbed_count: 0,
            latency_ms: 0,
        });

        Ok(SeedSessionResponse {
            session_id,
            lease_id,
            lease_token,
            expires_at,
            secret_ids,
            placeholders,
            base_urls,
            proxy_urls,
            mitm_proxy_url,
            ca_cert_pem: self.ca.ca_cert_pem().to_string(),
            ca_bundle_pem: self.ca.ca_bundle_pem().to_string(),
        })
    }

    /// Rotates a single secret value in RAM for an active cloud session without dropping
    /// its lease or existing `as_ph_...` placeholders.
    pub fn rotate_session_secret(
        &self,
        session_id: &str,
        key: &str,
        req: RotateSessionSecretRequest,
    ) -> Result<RotateSessionSecretResponse, SessionError> {
        if self.is_panic_locked() {
            return Err(SessionError::PanicLocked(
                "daemon is locked by panic killswitch".into(),
            ));
        }
        validate_key_name(key).map_err(|e| SessionError::BadRequest(e.to_string()))?;
        if req.value.is_empty() {
            return Err(SessionError::BadRequest(
                "rotated secret value must not be empty".into(),
            ));
        }
        if req.value.contains('\0') {
            return Err(SessionError::BadRequest(
                "rotated secret value must not contain NUL bytes".into(),
            ));
        }
        if let Some(ext) = req.extend_ttl_secs
            && (ext < 60 || ext > self.max_session_ttl_secs)
        {
            return Err(SessionError::BadRequest(format!(
                "extend_ttl_secs ({ext}) must be within 60..={}",
                self.max_session_ttl_secs
            )));
        }

        let (version, rotated_at, fingerprint, expires_at) = {
            let mut sessions = self
                .cloud_sessions
                .write()
                .expect("cloud_sessions write lock poisoned");
            let Some(record) = sessions.get_mut(session_id) else {
                return Err(SessionError::NotFound(format!(
                    "session '{session_id}' not found"
                )));
            };
            if !record.is_active() {
                return Err(SessionError::Expired(format!(
                    "session '{session_id}' has expired"
                )));
            }
            if !record.secret_ids.iter().any(|s| s == key) {
                return Err(SessionError::NotFound(format!(
                    "secret '{key}' does not belong to session '{session_id}'"
                )));
            }

            // Verify backing lease is still valid before mutating store.
            {
                let reg = self.registry.read().expect("registry lock");
                match reg.data.leases.get(&record.lease_id) {
                    Some(l) if l.is_valid() => {}
                    _ => {
                        return Err(SessionError::Expired(format!(
                            "lease '{}' for session '{session_id}' is no longer active",
                            record.lease_id
                        )));
                    }
                }
            }

            // Replace value in place (old SecretString is dropped and zeroized).
            self.store
                .set(key, SecretString::from(req.value))
                .map_err(|e| SessionError::BadRequest(e.to_string()))?;
            let fingerprint = self.store.fingerprint(key).unwrap_or_default();

            let now = Utc::now();
            let mut new_expires_at = record.expires_at;
            let version = {
                let mut reg = self.registry.write().expect("registry lock");
                let v = if let Some(meta) = reg.data.secrets.get_mut(key) {
                    meta.lifecycle.version += 1;
                    meta.lifecycle.rotated_at = Some(now);
                    meta.lifecycle.updated_at = now;
                    meta.lifecycle.version
                } else {
                    1
                };
                if let Some(ext) = req.extend_ttl_secs {
                    new_expires_at = now + Duration::seconds(ext);
                    if let Some(lease) = reg.data.leases.get_mut(&record.lease_id) {
                        lease.expires_at = new_expires_at;
                    }
                    record.expires_at = new_expires_at;
                    self.placeholders
                        .extend_session_expiry(&record.lease_id, new_expires_at);
                }
                let _ = reg.save();
                v
            };

            (version, now, fingerprint, new_expires_at)
        };

        self.notify_catalog_changed();
        let _ = self.audit.record(NewAuditEvent {
            session_id: session_id.to_string(),
            caller: "admin".into(),
            pid: Some(std::process::id()),
            secret_id: Some(key.to_string()),
            action: "cloud_session_rotate".into(),
            target_host: None,
            method: Some("PUT".into()),
            path: Some(format!("/admin/v1/sessions/{session_id}/secrets/{key}")),
            decision: AuditDecision::Allow,
            reason: format!("rotated in-RAM secret to v{version} (fp={fingerprint})"),
            status_code: Some(200),
            scrubbed_count: 0,
            latency_ms: 0,
        });

        Ok(RotateSessionSecretResponse {
            session_id: session_id.to_string(),
            secret_id: key.to_string(),
            version,
            rotated_at,
            fingerprint,
            expires_at,
        })
    }

    /// Idempotently wipes a cloud session: revokes its lease and placeholders and removes/zeroizes
    /// all of that session's secret values from RAM.
    pub fn wipe_session(&self, session_id: &str) -> WipeSessionResponse {
        let removed_record = {
            let mut sessions = self
                .cloud_sessions
                .write()
                .expect("cloud_sessions write lock poisoned");
            sessions.remove(session_id).map(|record| {
                let (secrets_removed, lease_revoked) = self.wipe_session_record(&record);
                (record, secrets_removed, lease_revoked)
            })
        };

        let Some((record, secrets_removed, lease_revoked)) = removed_record else {
            return WipeSessionResponse {
                session_id: session_id.to_string(),
                existed: false,
                secrets_removed: 0,
                lease_revoked: false,
            };
        };

        self.notify_catalog_changed();
        let _ = self.audit.record(NewAuditEvent {
            session_id: session_id.to_string(),
            caller: "admin".into(),
            pid: Some(std::process::id()),
            secret_id: None,
            action: "cloud_session_wipe".into(),
            target_host: None,
            method: Some("DELETE".into()),
            path: Some(format!("/admin/v1/sessions/{session_id}")),
            decision: AuditDecision::Allow,
            reason: format!(
                "wiped session; removed {secrets_removed} secret(s) and revoked lease '{}'",
                record.lease_id
            ),
            status_code: Some(200),
            scrubbed_count: 0,
            latency_ms: 0,
        });

        WipeSessionResponse {
            session_id: session_id.to_string(),
            existed: true,
            secrets_removed,
            lease_revoked,
        }
    }

    fn wipe_session_record(&self, record: &CloudSessionRecord) -> (usize, bool) {
        let lease_revoked = {
            let mut reg = self.registry.write().expect("registry lock");
            let mut revoked = false;
            if let Some(lease) = reg.data.leases.get_mut(&record.lease_id) {
                lease.revoked = true;
                revoked = true;
            }
            for id in &record.secret_ids {
                reg.data.secrets.remove(id);
            }
            let _ = reg.save();
            revoked
        };
        self.placeholders.revoke_by_session(&record.lease_id);
        {
            let mut prev = self.previous_values.write().expect("prev lock");
            for id in &record.secret_ids {
                prev.remove(id);
            }
        }
        let secrets_removed = self.store.remove_many(&record.secret_ids).unwrap_or(0);
        (secrets_removed, lease_revoked)
    }

    /// Reaps any expired cloud sessions, zeroizing their secret values from RAM.
    pub fn reap_expired_sessions(&self) -> usize {
        let reaped: Vec<(String, String, usize)> = {
            let mut sessions = self
                .cloud_sessions
                .write()
                .expect("cloud_sessions write lock poisoned");
            let expired_ids: Vec<String> = sessions
                .iter()
                .filter(|(_, rec)| !rec.is_active())
                .map(|(id, _)| id.clone())
                .collect();
            let mut out = Vec::with_capacity(expired_ids.len());
            for id in expired_ids {
                if let Some(record) = sessions.remove(&id) {
                    let (removed, _) = self.wipe_session_record(&record);
                    out.push((id, record.lease_id, removed));
                }
            }
            out
        };

        if !reaped.is_empty() {
            self.notify_catalog_changed();
            for (sid, lease_id, removed) in &reaped {
                let _ = self.audit.record(NewAuditEvent {
                    session_id: sid.clone(),
                    caller: "session-reaper".into(),
                    pid: Some(std::process::id()),
                    secret_id: None,
                    action: "cloud_session_reap".into(),
                    target_host: None,
                    method: None,
                    path: None,
                    decision: AuditDecision::Allow,
                    reason: format!(
                        "reaped expired session; zeroized {removed} secret(s) and revoked lease '{lease_id}'"
                    ),
                    status_code: None,
                    scrubbed_count: 0,
                    latency_ms: 0,
                });
            }
        }

        reaped.len()
    }

    pub fn list_cloud_sessions(&self) -> Vec<CloudSessionSummary> {
        let sessions = self
            .cloud_sessions
            .read()
            .expect("cloud_sessions read lock poisoned");
        sessions.values().map(CloudSessionRecord::summary).collect()
    }

    pub fn is_debug_enabled(&self) -> bool {
        self.debug_enabled.load(Ordering::SeqCst)
    }

    pub fn set_debug_enabled(&self, enabled: bool) -> bool {
        self.debug_enabled.store(enabled, Ordering::SeqCst);
        let _ = self.audit.record(NewAuditEvent {
            session_id: "admin".into(),
            caller: "admin".into(),
            pid: Some(std::process::id()),
            secret_id: None,
            action: "admin_debug_toggle".into(),
            target_host: None,
            method: Some("POST".into()),
            path: Some("/admin/v1/debug/toggle".into()),
            decision: AuditDecision::Allow,
            reason: format!("live debug mode set to {enabled}"),
            status_code: Some(200),
            scrubbed_count: 0,
            latency_ms: 0,
        });
        enabled
    }

    pub fn debug_response(&self) -> DebugResponse {
        if !self.is_debug_enabled() {
            return DebugResponse {
                enabled: false,
                snapshot: None,
            };
        }
        let active_sessions = self.list_cloud_sessions();
        let active_leases_count = {
            let reg = self.registry.read().expect("registry lock");
            reg.data.leases.values().filter(|l| l.is_valid()).count()
        };
        let active_placeholders_count = self.placeholders.active_entries().len();
        let recent_audit = self
            .audit
            .query(&AuditFilter {
                limit: 25,
                ..Default::default()
            })
            .unwrap_or_default();
        let http_addr = self.http_addr.read().expect("http_addr lock").clone();
        let mitm_addr = self.mitm_addr.read().expect("mitm_addr lock").clone();
        let mode = if self.cloud_sidecar {
            "cloud_sidecar".into()
        } else {
            "local".into()
        };

        DebugResponse {
            enabled: true,
            snapshot: Some(DebugSnapshot {
                mode,
                version: env!("CARGO_PKG_VERSION").into(),
                pid: std::process::id(),
                uptime_secs: (Utc::now() - self.started_at).num_seconds().max(0),
                panic_locked: self.is_panic_locked(),
                in_memory: self.store.is_in_memory(),
                http_addr,
                mitm_addr,
                allowed_gateway_hosts: (*self.allowed_gateway_hosts).clone(),
                secrets_count: self.store.len(),
                active_placeholders_count,
                active_leases_count,
                active_sessions,
                audit_entries_buffered: self.audit.buffered_len(),
                recent_audit,
            }),
        }
    }
    fn mcp_lease_and_caller(
        &self,
        auth: &McpRequestAuth,
        default_caller: &str,
    ) -> Result<(Option<LeaseRecord>, CallerContext), String> {
        let lease = self.resolve_lease(auth.bearer_token.as_deref())?;
        let session_id = lease
            .as_ref()
            .map(|l| l.id.clone())
            .unwrap_or_else(|| "mcp-http".into());
        let caller_name = auth
            .caller
            .clone()
            .or_else(|| lease.as_ref().map(|l| l.caller.clone()))
            .unwrap_or_else(|| default_caller.to_string());
        Ok((
            lease,
            CallerContext {
                session_id,
                caller: caller_name,
                pid: None,
            },
        ))
    }
}

#[async_trait]
impl McpBrokerBackend for DaemonState {
    async fn list_secrets(
        &self,
        filter: SecretListFilter,
        auth: &McpRequestAuth,
    ) -> Result<Vec<SecretMeta>, String> {
        let (lease, _) = self.mcp_lease_and_caller(auth, "mcp")?;
        Ok(self.list_secrets_filtered(&filter, lease.as_ref()))
    }

    async fn describe_secret(
        &self,
        secret_id: &str,
        auth: &McpRequestAuth,
    ) -> Result<Option<SecretMeta>, String> {
        let (lease, _) = self.mcp_lease_and_caller(auth, "mcp")?;
        Ok(self.get_secret_meta(secret_id, lease.as_ref()))
    }

    async fn list_profiles(&self, auth: &McpRequestAuth) -> Result<Vec<ExecProfile>, String> {
        let (lease, _) = self.mcp_lease_and_caller(auth, "mcp")?;
        Ok(self.list_profiles_filtered(lease.as_ref()))
    }

    async fn http_request(
        &self,
        req: BrokerHttpRequest,
        auth: &McpRequestAuth,
    ) -> Result<BrokerHttpResponse, String> {
        let (lease, caller) = self.mcp_lease_and_caller(auth, "mcp")?;
        self.http_for_caller(&req, lease.as_ref(), &caller).await
    }

    async fn check_secrets(
        &self,
        secret_id: Option<&str>,
        auth: &McpRequestAuth,
    ) -> Result<Vec<CheckResult>, String> {
        let (lease, caller) = self.mcp_lease_and_caller(auth, "mcp")?;
        self.check_for_caller(secret_id, lease.as_ref(), &caller)
            .await
    }

    async fn sign_payload(
        &self,
        secret_id: &str,
        algorithm: SignAlgorithm,
        encoding: SignatureEncoding,
        payload: &str,
        auth: &McpRequestAuth,
    ) -> Result<SignOutput, String> {
        let (lease, caller) = self.mcp_lease_and_caller(auth, "mcp")?;
        self.sign_for_caller(
            secret_id,
            algorithm,
            encoding,
            payload,
            lease.as_ref(),
            &caller,
        )
    }

    async fn exec_profile(
        &self,
        profile_name: &str,
        command: Vec<String>,
        stdin: Option<String>,
        auth: &McpRequestAuth,
    ) -> Result<ExecResponse, String> {
        let default_caller = format!("mcp:profile:{profile_name}");
        let (lease, caller) = self.mcp_lease_and_caller(auth, &default_caller)?;
        let req = ExecRequest {
            secrets: Vec::new(),
            profile: Some(profile_name.to_string()),
            env_map: BTreeMap::new(),
            mode: ExecMode::Auto,
            command,
            cwd: None,
            stdin,
            timeout_secs: Some(60),
        };
        self.exec_for_caller(&req, lease.as_ref(), &caller).await
    }

    async fn audit_recent(
        &self,
        limit: usize,
        secret_id: Option<&str>,
        denied_only: bool,
        auth: &McpRequestAuth,
    ) -> Result<Vec<AuditEntry>, String> {
        let (lease, _) = self.mcp_lease_and_caller(auth, "mcp")?;
        self.audit
            .query(&AuditFilter {
                limit,
                secret_id: secret_id.map(str::to_string),
                session_id: lease.map(|l| l.id),
                denied_only,
            })
            .map_err(|e| e.to_string())
    }

    fn subscribe_catalog_changes(&self) -> Option<broadcast::Receiver<()>> {
        Some(self.catalog_tx.subscribe())
    }
}

fn load_or_create_agent_token(path: &Path) -> anyhow::Result<String> {
    if path.exists() {
        let existing = fs::read_to_string(path)?.trim().to_string();
        if !existing.is_empty() {
            return Ok(existing);
        }
    }
    let mut bytes = [0u8; 24];
    rand::rng().fill_bytes(&mut bytes);
    let token = format!("as_local_{}", hex::encode(bytes));
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(token.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, &token)?;
    }
    Ok(token)
}
