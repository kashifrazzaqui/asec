use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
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
use secrets_store::SecretStore;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use crate::paths::DaemonPaths;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HealthResponse {
    pub status: String,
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
    pub store: SecretStore,
    pub registry: Arc<RwLock<Registry>>,
    pub audit: AuditLog,
    pub placeholders: PlaceholderTable,
    pub ca: Arc<LocalCa>,
    pub panic_locked: Arc<AtomicBool>,
    pub default_tcp_token: String,
    pub catalog_tx: broadcast::Sender<()>,
    pub http_addr: Arc<RwLock<String>>,
    pub mitm_addr: Arc<RwLock<String>>,
    pub started_at: DateTime<Utc>,
    pub shutdown: CancellationToken,
    pub previous_values: Arc<RwLock<HashMap<String, SecretString>>>,
    pub upstream_extra_ca_pem: Option<Vec<u8>>,
}

impl DaemonState {
    pub fn load(paths: DaemonPaths) -> anyhow::Result<Self> {
        paths.ensure_dirs()?;
        let store = SecretStore::load(&paths.secrets_file)?;
        let mut registry = Registry::load(&paths.registry_file)?;
        // Auto-sync any keys present in ~/.secrets that do not yet have metadata.
        let keys = store.keys();
        let added = registry.sync_keys(&keys);
        if !added.is_empty() && paths.secrets_file.exists() {
            let _ = registry.save();
        }
        let audit = AuditLog::open(&paths.audit_file)?;
        let ca = Arc::new(LocalCa::load_or_create(&paths.ca_dir)?);
        let default_tcp_token = load_or_create_agent_token(&paths.agent_token_file)?;
        let (catalog_tx, _) = broadcast::channel(64);

        Ok(Self {
            paths,
            store,
            registry: Arc::new(RwLock::new(registry)),
            audit,
            placeholders: PlaceholderTable::new(),
            ca,
            panic_locked: Arc::new(AtomicBool::new(false)),
            default_tcp_token,
            catalog_tx,
            http_addr: Arc::new(RwLock::new(String::new())),
            mitm_addr: Arc::new(RwLock::new(String::new())),
            started_at: Utc::now(),
            shutdown: CancellationToken::new(),
            previous_values: Arc::new(RwLock::new(HashMap::new())),
            upstream_extra_ca_pem: None,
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
        let keys = self.store.keys();
        // Hold registry write lock across disk load so a delayed watcher event cannot
        // overwrite a newer in-memory mutation with a stale snapshot from disk.
        let mut guard = self.registry.write().expect("registry lock poisoned");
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

    pub fn proxy_endpoints(&self) -> ProxyEnvEndpoints {
        let http = self.http_addr.read().expect("http_addr lock").clone();
        let mitm = self.mitm_addr.read().expect("mitm_addr lock").clone();
        ProxyEnvEndpoints {
            http_api_base: format!("http://{http}"),
            mitm_proxy_url: format!("http://{mitm}"),
            ca_bundle_path: self.ca.ca_bundle_path().to_path_buf(),
        }
    }

    pub fn health(&self) -> HealthResponse {
        let http = self.http_addr.read().expect("http_addr lock").clone();
        let mitm = self.mitm_addr.read().expect("mitm_addr lock").clone();
        HealthResponse {
            status: "ok".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            pid: std::process::id(),
            started_at: self.started_at,
            panic_locked: self.is_panic_locked(),
            secrets_count: self.store.len(),
            http_addr: http.clone(),
            mitm_addr: mitm,
            mcp_endpoint: format!("http://{http}/mcp"),
            ca_bundle_path: self.ca.ca_bundle_path().to_string_lossy().into_owned(),
        }
    }

    pub fn resolve_lease(&self, bearer: Option<&str>) -> Result<Option<LeaseRecord>, String> {
        let Some(token) = bearer else {
            return Ok(None);
        };
        if token == self.default_tcp_token {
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
