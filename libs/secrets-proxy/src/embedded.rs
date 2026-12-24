use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use chrono::{Duration, Utc};
use futures::StreamExt;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto as hyper_auto;
use schemars::JsonSchema;
use secrecy::SecretString;
use secrets_audit::{
    AuditDecision, AuditEntry, AuditFilter, AuditLog, ChainVerification,
    DEFAULT_IN_MEMORY_CAPACITY, NewAuditEvent,
};
use secrets_policy::strip_port;
use secrets_registry::{InjectionSpec, Registry, SecretMeta, SecretStatus, infer_secret_meta};
use secrets_scrubber::Scrubber;
use secrets_store::{SecretStore, validate_key_name};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::ProxyError;
use crate::broker::CallerContext;
use crate::mitm::{
    LocalCa, MitmProxyContext, PlaceholderEntry, PlaceholderTable, serve_mitm_proxy,
};
use crate::reverse::forward_reverse_proxy;

const MAX_PROXY_REQ_BODY_BYTES: usize = 16 * 1024 * 1024;
type EmbeddedHttpBody = UnsyncBoxBody<Bytes, std::io::Error>;

/// Configuration for running `asec`'s reverse proxy and selective CONNECT MITM proxy
/// embedded inside a host daemon (such as local `kcode __daemon`) on ephemeral loopback ports.
#[derive(Debug, Clone)]
pub struct EmbeddedProxyConfig {
    /// Optional host-owned state directory (for example `<kcode_data_dir>/secrets-broker`).
    /// When `None`, registry, audit log, and local CA live strictly in RAM (zero disk writes).
    /// Never reads or writes `~/.agent-secrets`.
    pub state_dir: Option<PathBuf>,
    /// Optional POSIX secrets file to load/watch. When `None`, secrets live strictly in RAM
    /// and are seeded dynamically via [`EmbeddedProxy::upsert_secret`].
    pub secrets_file: Option<PathBuf>,
    /// Bounded ring capacity when running with an in-memory audit log (`state_dir == None`).
    pub audit_ring_capacity: usize,
    /// Optional extra upstream root CA PEM (useful for offline TLS tests or corporate proxies).
    pub upstream_extra_ca_pem: Option<Vec<u8>>,
}

impl Default for EmbeddedProxyConfig {
    fn default() -> Self {
        Self {
            state_dir: None,
            secrets_file: None,
            audit_ring_capacity: DEFAULT_IN_MEMORY_CAPACITY,
            upstream_extra_ca_pem: None,
        }
    }
}

/// Ephemeral proxy environment and session-bound placeholders returned to an embedded host.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EmbeddedSessionEnv {
    pub session_id: String,
    pub placeholders: BTreeMap<String, String>,
    pub base_urls: BTreeMap<String, String>,
    pub proxy_urls: BTreeMap<String, String>,
    pub mitm_proxy_url: String,
    pub ca_bundle_path: PathBuf,
    pub ca_cert_pem: String,
}

#[derive(Clone)]
struct EmbeddedState {
    store: SecretStore,
    registry: Arc<RwLock<Registry>>,
    audit: AuditLog,
    placeholders: PlaceholderTable,
    ca: Arc<LocalCa>,
    panic_locked: Arc<AtomicBool>,
    upstream_extra_ca_pem: Option<Vec<u8>>,
}

impl EmbeddedState {
    fn secret_meta(&self, id: &str) -> Option<SecretMeta> {
        let reg = self.registry.read().expect("embedded registry read lock");
        reg.data.secrets.get(id).cloned()
    }

    fn scrubber(&self) -> Scrubber {
        Scrubber::from_secrets(&self.store.all_for_scrubbing())
    }
}

/// Pure-Rust, Windows/Linux/macOS-portable embedded credential proxy bound strictly on
/// ephemeral loopback TCP ports (`127.0.0.1:0`), with zero `rmcp`, Unix socket, `flock`,
/// or `launchd`/`systemd` host assumptions.
pub struct EmbeddedProxy {
    state: EmbeddedState,
    http_addr: SocketAddr,
    mitm_addr: SocketAddr,
    shutdown: CancellationToken,
    handles: Vec<JoinHandle<()>>,
}

impl EmbeddedProxy {
    /// Starts the embedded reverse proxy + selective CONNECT MITM proxy on ephemeral loopback
    /// ports (`127.0.0.1:0`).
    pub async fn start(cfg: EmbeddedProxyConfig) -> Result<Self, ProxyError> {
        let store = match cfg.secrets_file {
            Some(ref path) => SecretStore::load(path).map_err(|e| {
                ProxyError::InvalidRequest(format!("secrets store load failed: {e}"))
            })?,
            None => SecretStore::in_memory(),
        };

        let (mut registry, audit, ca) = match cfg.state_dir {
            Some(ref dir) => {
                std::fs::create_dir_all(dir)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
                }
                let reg = Registry::load(dir.join("registry.toml")).map_err(|e| {
                    ProxyError::InvalidRequest(format!("embedded registry load failed: {e}"))
                })?;
                let audit = AuditLog::open(dir.join("audit.jsonl")).map_err(|e| {
                    ProxyError::InvalidRequest(format!("embedded audit open failed: {e}"))
                })?;
                let ca = LocalCa::load_or_create(&dir.join("ca"))?;
                (reg, audit, Arc::new(ca))
            }
            None => (
                Registry::in_memory(),
                AuditLog::in_memory(cfg.audit_ring_capacity.max(1)),
                Arc::new(LocalCa::in_memory()?),
            ),
        };

        let existing_keys = store.keys();
        if !existing_keys.is_empty() {
            let added = registry.sync_keys(&existing_keys);
            if !added.is_empty() {
                let _ = registry.save();
            }
        }

        let http_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let http_addr = http_listener.local_addr()?;

        let mitm_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let mitm_addr = mitm_listener.local_addr()?;

        let state = EmbeddedState {
            store,
            registry: Arc::new(RwLock::new(registry)),
            audit,
            placeholders: PlaceholderTable::new(),
            ca,
            panic_locked: Arc::new(AtomicBool::new(false)),
            upstream_extra_ca_pem: cfg.upstream_extra_ca_pem,
        };

        let shutdown = CancellationToken::new();
        let h_http = tokio::spawn(serve_embedded_reverse_proxy(
            http_listener,
            state.clone(),
            shutdown.clone(),
        ));
        let mitm_ctx = MitmProxyContext {
            store: state.store.clone(),
            placeholders: state.placeholders.clone(),
            ca: state.ca.clone(),
            audit: state.audit.clone(),
            panic_locked: state.panic_locked.clone(),
            upstream_extra_ca_pem: state.upstream_extra_ca_pem.clone(),
        };
        let mitm_shutdown = shutdown.clone();
        let h_mitm = tokio::spawn(async move {
            let _ = serve_mitm_proxy(mitm_listener, mitm_ctx, mitm_shutdown).await;
        });

        Ok(Self {
            state,
            http_addr,
            mitm_addr,
            shutdown,
            handles: vec![h_http, h_mitm],
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn mitm_addr(&self) -> SocketAddr {
        self.mitm_addr
    }

    pub fn http_base_url(&self) -> String {
        format!("http://{}", self.http_addr)
    }

    pub fn mitm_proxy_url(&self) -> String {
        format!("http://{}", self.mitm_addr)
    }

    pub fn ca_cert_pem(&self) -> &str {
        self.state.ca.ca_cert_pem()
    }

    pub fn ca_bundle_pem(&self) -> &str {
        self.state.ca.ca_bundle_pem()
    }

    pub fn ca_bundle_path(&self) -> &Path {
        self.state.ca.ca_bundle_path()
    }

    pub fn store(&self) -> &SecretStore {
        &self.state.store
    }

    pub fn audit(&self) -> &AuditLog {
        &self.state.audit
    }

    pub fn placeholders(&self) -> &PlaceholderTable {
        &self.state.placeholders
    }

    pub fn scrubber(&self) -> Scrubber {
        self.state.scrubber()
    }

    pub fn secret_ids(&self) -> Vec<String> {
        self.state.store.keys()
    }

    pub fn secret_meta(&self, id: &str) -> Option<SecretMeta> {
        self.state.secret_meta(id)
    }

    /// Inserts or rotates a secret in the embedded store and updates its policy metadata.
    /// Existing active placeholders bound to `id` immediately pick up the new value.
    pub fn upsert_secret(
        &self,
        id: &str,
        value: SecretString,
        meta_override: Option<SecretMeta>,
    ) -> Result<SecretMeta, ProxyError> {
        validate_key_name(id)
            .map_err(|e| ProxyError::InvalidRequest(format!("invalid secret key: {e}")))?;
        self.state
            .store
            .set(id, value)
            .map_err(|e| ProxyError::InvalidRequest(format!("failed storing secret: {e}")))?;

        let meta = {
            let mut reg = self
                .state
                .registry
                .write()
                .expect("embedded registry write lock");
            let mut meta = match meta_override {
                Some(mut m) => {
                    m.id = id.to_string();
                    m
                }
                None => reg
                    .data
                    .secrets
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| infer_secret_meta(id)),
            };
            meta.lifecycle.updated_at = Utc::now();
            reg.data.secrets.insert(id.to_string(), meta.clone());
            let _ = reg.save();
            meta
        };
        Ok(meta)
    }

    /// Removes a secret from the embedded store and registry and revokes all active placeholders
    /// referencing it.
    pub fn remove_secret(&self, id: &str) -> Result<bool, ProxyError> {
        validate_key_name(id)
            .map_err(|e| ProxyError::InvalidRequest(format!("invalid secret key: {e}")))?;
        self.state.placeholders.revoke_by_secret(id);
        let removed = self
            .state
            .store
            .remove(id)
            .map_err(|e| ProxyError::InvalidRequest(format!("failed removing secret: {e}")))?;
        let mut reg = self
            .state
            .registry
            .write()
            .expect("embedded registry write lock");
        reg.data.secrets.remove(id);
        let _ = reg.save();
        Ok(removed)
    }

    /// Mints session-bound `as_ph_...` placeholders and reverse/MITM proxy endpoints for the
    /// requested secrets without exposing any raw secret value.
    pub fn mint_session_env(
        &self,
        session_id: &str,
        caller: &str,
        secret_ids: &[String],
        ttl: Duration,
    ) -> Result<EmbeddedSessionEnv, ProxyError> {
        if self.is_panic_locked() {
            return Err(ProxyError::PolicyDenied(
                "embedded proxy is locked by panic killswitch".into(),
            ));
        }

        // Validate every requested secret before minting any placeholder.
        let metas: Vec<SecretMeta> = {
            let reg = self
                .state
                .registry
                .read()
                .expect("embedded registry read lock");
            let mut resolved = Vec::with_capacity(secret_ids.len());
            for sid in secret_ids {
                if !self.state.store.contains(sid) {
                    return Err(ProxyError::SecretNotFound(sid.clone()));
                }
                let meta = reg
                    .data
                    .secrets
                    .get(sid)
                    .cloned()
                    .ok_or_else(|| ProxyError::SecretNotFound(sid.clone()))?;
                if matches!(
                    meta.lifecycle.status,
                    SecretStatus::Disabled | SecretStatus::Revoked
                ) {
                    return Err(ProxyError::PolicyDenied(format!(
                        "secret '{sid}' is not active"
                    )));
                }
                if meta.binding.allowed_hosts.is_empty() {
                    return Err(ProxyError::PolicyDenied(format!(
                        "secret '{sid}' has no allowed_hosts configured"
                    )));
                }
                resolved.push(meta);
            }
            resolved
        };

        let http_base = self.http_base_url();
        let mut placeholders = BTreeMap::new();
        let mut base_urls = BTreeMap::new();
        let mut proxy_urls = BTreeMap::new();

        for meta in metas {
            let ph = self.state.placeholders.mint(
                &meta.id,
                meta.binding.allowed_hosts.clone(),
                session_id,
                caller,
                ttl,
            );
            let proxy_url = format!("{http_base}/v1/proxy/{}", meta.id);
            placeholders.insert(meta.id.clone(), ph);
            proxy_urls.insert(meta.id.clone(), proxy_url.clone());
            if let Some(ref env_name) = meta.binding.base_url_env {
                base_urls.insert(env_name.clone(), proxy_url);
            }
        }

        Ok(EmbeddedSessionEnv {
            session_id: session_id.to_string(),
            placeholders,
            base_urls,
            proxy_urls,
            mitm_proxy_url: self.mitm_proxy_url(),
            ca_bundle_path: self.ca_bundle_path().to_path_buf(),
            ca_cert_pem: self.ca_cert_pem().to_string(),
        })
    }

    /// Revokes all active placeholders associated with `session_id`.
    pub fn revoke_session(&self, session_id: &str) {
        self.state.placeholders.revoke_by_session(session_id);
    }

    pub fn panic_lock(&self) {
        self.state.panic_locked.store(true, Ordering::SeqCst);
        self.state.placeholders.revoke_all();
    }

    pub fn unpanic(&self) {
        self.state.panic_locked.store(false, Ordering::SeqCst);
    }

    pub fn is_panic_locked(&self) -> bool {
        self.state.panic_locked.load(Ordering::SeqCst)
    }

    pub fn audit_recent(&self, filter: &AuditFilter) -> Result<Vec<AuditEntry>, ProxyError> {
        self.state
            .audit
            .query(filter)
            .map_err(|e| ProxyError::InvalidRequest(format!("audit query error: {e}")))
    }

    pub fn verify_audit_chain(&self) -> Result<ChainVerification, ProxyError> {
        self.state
            .audit
            .verify_chain()
            .map_err(|e| ProxyError::InvalidRequest(format!("audit verify error: {e}")))
    }

    /// Cancels both loopback proxy listeners immediately.
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    /// Cancels and awaits graceful exit of both listener tasks.
    pub async fn stop(mut self) {
        self.shutdown.cancel();
        for handle in self.handles.drain(..) {
            let _ = handle.await;
        }
    }
}

impl Drop for EmbeddedProxy {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn serve_embedded_reverse_proxy(
    listener: TcpListener,
    state: EmbeddedState,
    shutdown: CancellationToken,
) {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accept = listener.accept() => {
                let (stream, _) = match accept {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "embedded reverse proxy accept error");
                        continue;
                    }
                };
                let st = state.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let s = st.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_embedded_http(req, s).await,
                            )
                        }
                    });
                    let _ = hyper_auto::Builder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, svc)
                        .await;
                });
            }
        }
    }
}

fn check_loopback_and_origin(headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    if headers.contains_key(http::header::ORIGIN) {
        return Err((
            StatusCode::FORBIDDEN,
            "cross-origin browser requests are blocked by embedded secrets proxy".into(),
        ));
    }
    if let Some(host_val) = headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        let clean = strip_port(host_val.trim()).to_ascii_lowercase();
        if !matches!(clean.as_str(), "127.0.0.1" | "localhost" | "::1") {
            return Err((
                StatusCode::FORBIDDEN,
                format!("non-loopback Host header '{clean}' rejected"),
            ));
        }
    }
    Ok(())
}

fn extract_placeholder_from_request(
    meta: Option<&SecretMeta>,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Option<String> {
    if let Some(v) = headers
        .get("x-agent-secrets-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        && v.starts_with("as_ph_")
    {
        return Some(v.to_string());
    }
    if let Some(tok) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim)
        && tok.starts_with("as_ph_")
    {
        return Some(tok.to_string());
    }

    if let Some(meta) = meta {
        match &meta.binding.injection {
            InjectionSpec::Header { name, prefix } => {
                if let Some(raw) = headers.get(name.as_str()).and_then(|v| v.to_str().ok()) {
                    let stripped = match prefix.as_deref() {
                        Some(p) => raw.strip_prefix(p).unwrap_or(raw),
                        None => raw,
                    }
                    .trim();
                    if stripped.starts_with("as_ph_") {
                        return Some(stripped.to_string());
                    }
                }
            }
            InjectionSpec::Basic { .. } | InjectionSpec::BasicSecret { .. } => {
                if let Some(auth) = headers
                    .get(http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| {
                        s.strip_prefix("Basic ")
                            .or_else(|| s.strip_prefix("basic "))
                    })
                    && let Ok(decoded) = BASE64_STANDARD.decode(auth.trim())
                    && let Ok(pair) = String::from_utf8(decoded)
                    && let Some((_, pass)) = pair.split_once(':')
                    && pass.starts_with("as_ph_")
                {
                    return Some(pass.to_string());
                }
            }
            InjectionSpec::Query { param } => {
                if let Some(q) = query {
                    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                        if k == param.as_str() && v.starts_with("as_ph_") {
                            return Some(v.into_owned());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for header_name in [
        "x-api-key",
        "x-goog-api-key",
        "api-key",
        "authorization",
        "x-subscription-token",
    ] {
        if let Some(raw) = headers.get(header_name).and_then(|v| v.to_str().ok()) {
            let trimmed = raw.trim();
            if trimmed.starts_with("as_ph_") {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

async fn handle_embedded_http(
    req: Request<Incoming>,
    state: EmbeddedState,
) -> Response<EmbeddedHttpBody> {
    if let Err((status, msg)) = check_loopback_and_origin(req.headers()) {
        return json_err(status, &msg);
    }

    let path = req.uri().path().to_string();
    if path == "/healthz" {
        let locked = state.panic_locked.load(Ordering::SeqCst);
        let status = if locked {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        };
        let body = serde_json::json!({
            "status": if locked { "panic_locked" } else { "ok" },
            "mode": "embedded",
            "secrets_count": state.store.len(),
            "panic_locked": locked,
        })
        .to_string();
        return Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(full_body(body))
            .unwrap();
    }

    let Some(rest) = path.strip_prefix("/v1/proxy/") else {
        return json_err(StatusCode::NOT_FOUND, "not found");
    };
    let (secret_id, tail) = match rest.split_once('/') {
        Some((sid, t)) => (sid.to_string(), t.to_string()),
        None => (rest.to_string(), String::new()),
    };
    if secret_id.is_empty() {
        return json_err(StatusCode::NOT_FOUND, "missing secret_id");
    }

    let headers = req.headers().clone();
    let method = req.method().clone();
    let query = req.uri().query().map(str::to_string);
    let meta_opt = state.secret_meta(&secret_id);

    let Some(ph_token) =
        extract_placeholder_from_request(meta_opt.as_ref(), &headers, query.as_deref())
    else {
        return json_err(
            StatusCode::UNAUTHORIZED,
            "missing session placeholder token",
        );
    };

    let Some(entry): Option<PlaceholderEntry> = state.placeholders.lookup(&ph_token) else {
        return json_err(
            StatusCode::UNAUTHORIZED,
            "invalid or expired placeholder token",
        );
    };

    if entry.secret_id != secret_id {
        let reason = format!(
            "placeholder token is bound to '{}', not '{}'",
            entry.secret_id, secret_id
        );
        let _ = state.audit.record(NewAuditEvent {
            session_id: entry.session_id.clone(),
            caller: entry.caller.clone(),
            pid: None,
            secret_id: Some(secret_id.clone()),
            action: "embedded_reverse_proxy".into(),
            target_host: None,
            method: Some(method.to_string()),
            path: Some(path),
            decision: AuditDecision::Deny,
            reason: reason.clone(),
            status_code: Some(403),
            scrubbed_count: 0,
            latency_ms: 0,
        });
        return json_err(StatusCode::FORBIDDEN, &reason);
    }

    let Some(meta) = meta_opt else {
        return json_err(
            StatusCode::NOT_FOUND,
            &format!("secret '{secret_id}' not found"),
        );
    };

    let body_bytes = match req.into_body().collect().await {
        Ok(collected) => {
            let bytes = collected.to_bytes();
            if bytes.len() > MAX_PROXY_REQ_BODY_BYTES {
                return json_err(StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds 16 MiB");
            }
            bytes.to_vec()
        }
        Err(err) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &format!("failed reading request body: {err}"),
            );
        }
    };

    let caller = CallerContext {
        session_id: entry.session_id,
        caller: entry.caller,
        pid: None,
    };
    let panic_locked = state.panic_locked.load(Ordering::SeqCst);

    match forward_reverse_proxy(
        &meta,
        method,
        &tail,
        query.as_deref(),
        &headers,
        body_bytes,
        &state.store,
        state.scrubber(),
        &state.audit,
        None,
        panic_locked,
        &caller,
        state.upstream_extra_ca_pem.as_deref(),
    )
    .await
    {
        Ok(outcome) => {
            let mut builder = Response::builder().status(outcome.status);
            for (k, v) in outcome.headers {
                if let Some(name) = k {
                    builder = builder.header(name, v);
                }
            }
            let frame_stream = outcome.body_stream.map(|res| res.map(Frame::data));
            let body = UnsyncBoxBody::new(StreamBody::new(frame_stream));
            builder.body(body).unwrap_or_else(|_| {
                json_err(StatusCode::INTERNAL_SERVER_ERROR, "response build error")
            })
        }
        Err(err) => {
            let msg = err.to_string();
            let status = if msg.starts_with("policy denied:") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_GATEWAY
            };
            json_err(status, &msg)
        }
    }
}

fn full_body(s: impl Into<Bytes>) -> EmbeddedHttpBody {
    Full::new(s.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn json_err(status: StatusCode, msg: &str) -> Response<EmbeddedHttpBody> {
    let body = serde_json::json!({ "error": msg }).to_string();
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(full_body(body))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, routing::any};
    use tempfile::TempDir;
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    async fn should_bind_ephemeral_loopback_proxy_swap_secrets_rotate_and_isolate_state() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("kcode-secrets-broker");

        // 1. Mock HTTP upstream echoing x-api-key.
        let app = Router::new().route(
            "/v1/messages",
            any(|req: axum::extract::Request| async move {
                let k = req
                    .headers()
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                format!("echo={k}")
            }),
        );
        let http_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_up_addr = http_up.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(http_up, app).await.unwrap();
        });

        // 2. Mock HTTPS upstream for CONNECT MITM.
        let upstream_ca = LocalCa::in_memory().unwrap();
        let tls_cfg = upstream_ca.server_config_for_host("127.0.0.1").unwrap();
        let https_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_up_addr = https_up.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(tls_cfg);
        tokio::spawn(async move {
            while let Ok((stream, _)) = https_up.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(stream).await {
                        let io = TokioIo::new(tls);
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let auth = req
                                .headers()
                                .get(http::header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                Bytes::from(format!("mitm={auth}")),
                            )))
                        });
                        let _ = hyper_auto::Builder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    }
                });
            }
        });

        // 3. Start EmbeddedProxy with state scoped strictly to `state_dir` and ephemeral ports.
        let proxy = EmbeddedProxy::start(EmbeddedProxyConfig {
            state_dir: Some(state_dir.clone()),
            secrets_file: None,
            audit_ring_capacity: 256,
            upstream_extra_ca_pem: Some(upstream_ca.ca_cert_pem().as_bytes().to_vec()),
        })
        .await
        .unwrap();

        assert_eq!(proxy.http_addr().ip(), Ipv4Addr::LOCALHOST);
        assert_eq!(proxy.mitm_addr().ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(proxy.http_addr().port(), 0);
        assert_ne!(proxy.mitm_addr().port(), 0);
        assert!(proxy.ca_bundle_path().starts_with(&state_dir));

        let mut ant_meta = infer_secret_meta("ANTHROPIC_API_KEY");
        ant_meta.binding.allowed_hosts = vec!["127.0.0.1".into()];
        ant_meta.binding.base_url = Some(format!("http://{http_up_addr}"));
        proxy
            .upsert_secret(
                "ANTHROPIC_API_KEY",
                SecretString::from("sk-ant-embedded-v1-123456"),
                Some(ant_meta),
            )
            .unwrap();

        let mut oai_meta = infer_secret_meta("OPENAI_API_KEY");
        oai_meta.binding.allowed_hosts = vec!["127.0.0.1".into()];
        oai_meta.binding.base_url = Some(format!("https://{https_up_addr}"));
        proxy
            .upsert_secret(
                "OPENAI_API_KEY",
                SecretString::from("sk-oai-embedded-v1-789012"),
                Some(oai_meta),
            )
            .unwrap();

        let env = proxy
            .mint_session_env(
                "sess-embed-1",
                "kcode-local",
                &["ANTHROPIC_API_KEY".into(), "OPENAI_API_KEY".into()],
                Duration::minutes(10),
            )
            .unwrap();
        let ant_ph = env.placeholders.get("ANTHROPIC_API_KEY").unwrap();
        let oai_ph = env.placeholders.get("OPENAI_API_KEY").unwrap();
        assert!(ant_ph.starts_with("as_ph_"));
        assert!(oai_ph.starts_with("as_ph_"));

        // 4. Reverse proxy swaps placeholder, scrubs response, rejects Origin & cross-secret reuse.
        let client = reqwest::Client::new();
        let ok = client
            .post(format!(
                "{}/v1/messages",
                env.proxy_urls["ANTHROPIC_API_KEY"]
            ))
            .header("x-api-key", ant_ph)
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status().as_u16(), 200);
        let text = ok.text().await.unwrap();
        assert_eq!(text, "echo=[REDACTED:ANTHROPIC_API_KEY]");

        let origin_blocked = client
            .post(format!(
                "{}/v1/messages",
                env.proxy_urls["ANTHROPIC_API_KEY"]
            ))
            .header(http::header::ORIGIN, "https://evil.example")
            .header("x-api-key", ant_ph)
            .send()
            .await
            .unwrap();
        assert_eq!(origin_blocked.status().as_u16(), 403);

        let cross_blocked = client
            .post(format!("{}/v1/messages", env.proxy_urls["OPENAI_API_KEY"]))
            .header("x-api-key", ant_ph)
            .send()
            .await
            .unwrap();
        assert_eq!(cross_blocked.status().as_u16(), 403);

        // 5. Selective CONNECT MITM swaps placeholder over HTTPS.
        let ca_cert = reqwest::Certificate::from_pem(env.ca_cert_pem.as_bytes()).unwrap();
        let mitm_client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(&env.mitm_proxy_url).unwrap())
            .add_root_certificate(ca_cert)
            .build()
            .unwrap();
        let mitm_ok = mitm_client
            .get(format!("https://{https_up_addr}/v1/models"))
            .header(http::header::AUTHORIZATION, format!("Bearer {oai_ph}"))
            .send()
            .await
            .unwrap();
        assert_eq!(mitm_ok.status().as_u16(), 200);
        assert_eq!(
            mitm_ok.text().await.unwrap(),
            "mitm=Bearer [REDACTED:OPENAI_API_KEY]"
        );

        // 6. Revoking session invalidates placeholders immediately; audit chain stays valid.
        proxy.revoke_session("sess-embed-1");
        let revoked = client
            .post(format!(
                "{}/v1/messages",
                env.proxy_urls["ANTHROPIC_API_KEY"]
            ))
            .header("x-api-key", ant_ph)
            .send()
            .await
            .unwrap();
        assert_eq!(revoked.status().as_u16(), 401);

        let chain = proxy.verify_audit_chain().unwrap();
        assert!(chain.valid);
        assert!(chain.entries_checked >= 3);

        // Avoid unused import warning in test scope.
        let _ = Body::empty();
        proxy.stop().await;
    }
}
