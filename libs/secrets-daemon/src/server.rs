use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post, put};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use chrono::{Duration, Utc};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto as hyper_auto;
use hyper_util::service::TowerToHyperService;
use secrecy::{ExposeSecret, SecretString};
use secrets_audit::{AuditDecision, AuditEntry, AuditFilter, ChainVerification, NewAuditEvent};
use secrets_mcp::{SecretListFilter, build_streamable_http_service};
use secrets_proxy::broker::{BrokerHttpRequest, CallerContext, run_healthcheck};
use secrets_proxy::exec::ExecRequest;
use secrets_proxy::mitm::{MitmProxyContext, serve_mitm_proxy};
use secrets_proxy::render::RenderExecRequest;
use secrets_proxy::reverse::forward_reverse_proxy;
use secrets_proxy::sign::{SignAlgorithm, SignatureEncoding};
use secrets_registry::{
    AccessMode, ExecProfile, HealthcheckConfig, InjectionSpec, LeaseSummary, SecretMeta,
    SecretStatus, hash_token, infer_secret_meta,
};
use secrets_store::validate_key_name;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::paths::DaemonConfig;
use crate::sidecar::{
    AdminListenerConfig, DEFAULT_ALLOWED_GATEWAY_HOSTS, DebugToggleRequest, DebugToggleResponse,
    RotateSessionSecretRequest, SeedSessionRequest, SessionError, SidecarConfig,
};
use crate::state::DaemonState;

#[derive(Debug, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub error: String,
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ApiErrorBody { error: msg.into() })).into_response()
}

pub fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers
        .get("x-agent-secrets-token")
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(|s| s.trim().to_string())
}

/// Validates loopback `Host` header (DNS-rebinding defense) and rejects browser `Origin` headers (CSRF defense).
pub fn check_loopback_and_origin(headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    check_gateway_host_and_origin_slices(headers, DEFAULT_ALLOWED_GATEWAY_HOSTS)
}

/// Validates `Host` against an explicit gateway allowlist (DNS-rebinding defense) and
/// unconditionally rejects browser `Origin` headers (anti-CSRF).
pub fn check_gateway_host_and_origin(
    headers: &HeaderMap,
    allowed_hosts: &[String],
) -> Result<(), (StatusCode, String)> {
    if headers.contains_key(http::header::ORIGIN) {
        return Err((
            StatusCode::FORBIDDEN,
            "cross-origin browser requests are blocked by agent-secrets".into(),
        ));
    }
    if let Some(host_val) = headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        let clean = secrets_policy::strip_port(host_val.trim()).to_ascii_lowercase();
        let allowed = allowed_hosts
            .iter()
            .any(|h| secrets_policy::strip_port(h.trim()).eq_ignore_ascii_case(&clean));
        if !allowed {
            return Err((
                StatusCode::FORBIDDEN,
                format!("Host header '{clean}' is not in allowed_gateway_hosts"),
            ));
        }
    }
    Ok(())
}

fn check_gateway_host_and_origin_slices(
    headers: &HeaderMap,
    allowed_hosts: &[&str],
) -> Result<(), (StatusCode, String)> {
    if headers.contains_key(http::header::ORIGIN) {
        return Err((
            StatusCode::FORBIDDEN,
            "cross-origin browser requests are blocked by agent-secrets".into(),
        ));
    }
    if let Some(host_val) = headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        let clean = secrets_policy::strip_port(host_val.trim()).to_ascii_lowercase();
        let allowed = allowed_hosts
            .iter()
            .any(|h| secrets_policy::strip_port(h.trim()).eq_ignore_ascii_case(&clean));
        if !allowed {
            return Err((
                StatusCode::FORBIDDEN,
                format!("non-loopback Host header '{clean}' rejected"),
            ));
        }
    }
    Ok(())
}

fn constant_time_token_eq(presented: &str, expected: &str) -> bool {
    let ha = hash_token(presented);
    let hb = hash_token(expected);
    let mut diff = 0u8;
    for (x, y) in ha.as_bytes().iter().zip(hb.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0 && ha.len() == hb.len()
}

fn caller_from_headers(
    headers: &HeaderMap,
    session_id: String,
    default_caller: &str,
) -> CallerContext {
    let caller = headers
        .get("x-agent-caller")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| default_caller.to_string());
    let pid = headers
        .get("x-agent-pid")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u32>().ok());
    CallerContext {
        session_id,
        caller,
        pid,
    }
}

fn extract_proxy_secret_id(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/v1/proxy/")?;
    let seg = rest.split('/').next().unwrap_or("");
    if seg.is_empty() { None } else { Some(seg) }
}

/// Extracts a session-bound placeholder token (`as_ph_...`) sent by an SDK targeting
/// `/v1/proxy/{secret_id}/...` via Bearer auth, secret-specific header (e.g. `x-api-key`,
/// `x-goog-api-key`), Basic auth password, or configured query parameter.
fn extract_proxy_placeholder(
    meta: Option<&SecretMeta>,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Option<String> {
    if let Some(tok) = extract_bearer(headers)
        && tok.starts_with("as_ph_")
    {
        return Some(tok);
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

    // Fallback scan across common SDK auth headers so cross-secret placeholder misuse
    // (e.g. sending an Anthropic `x-api-key: as_ph_...` to `/v1/proxy/STRIPE_API_KEY`)
    // is still caught and explicitly denied with 403 + audit log.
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

enum ReverseProxyAuth {
    Broker(Option<secrets_registry::LeaseRecord>),
    Placeholder(
        secrets_proxy::mitm::PlaceholderEntry,
        Option<secrets_registry::LeaseRecord>,
    ),
}

fn authenticate_reverse_proxy(
    state: &DaemonState,
    secret_id: &str,
    headers: &HeaderMap,
    query: Option<&str>,
    require_auth: bool,
    audit_mismatch: bool,
) -> Result<ReverseProxyAuth, (StatusCode, String)> {
    let bearer = extract_bearer(headers);
    if let Some(ref tok) = bearer {
        if !state.cloud_sidecar && tok == &state.default_tcp_token {
            return Ok(ReverseProxyAuth::Broker(None));
        }
        if !tok.starts_with("as_ph_") {
            return state
                .resolve_lease(Some(tok))
                .map(ReverseProxyAuth::Broker)
                .map_err(|e| (StatusCode::UNAUTHORIZED, e));
        }
    }

    let meta = state.get_secret_meta(secret_id, None);
    if let Some(ph) = extract_proxy_placeholder(meta.as_ref(), headers, query) {
        let Some(entry) = state.placeholders.lookup(&ph) else {
            return Err((
                StatusCode::UNAUTHORIZED,
                "invalid or expired placeholder token".into(),
            ));
        };
        if !state.is_session_lease_valid(&entry.session_id) {
            return Err((
                StatusCode::UNAUTHORIZED,
                format!("lease '{}' is no longer active", entry.session_id),
            ));
        }
        if entry.secret_id != secret_id {
            let reason = format!(
                "placeholder token is bound to '{}', not '{}'",
                entry.secret_id, secret_id
            );
            if audit_mismatch {
                let _ = state.audit.record(NewAuditEvent {
                    session_id: entry.session_id.clone(),
                    caller: entry.caller.clone(),
                    pid: None,
                    secret_id: Some(secret_id.to_string()),
                    action: "reverse_proxy".into(),
                    target_host: None,
                    method: None,
                    path: Some(format!("/v1/proxy/{secret_id}")),
                    decision: AuditDecision::Deny,
                    reason: reason.clone(),
                    status_code: Some(403),
                    scrubbed_count: 0,
                    latency_ms: 0,
                });
            }
            return Err((StatusCode::FORBIDDEN, reason));
        }
        let lease = if entry.session_id.starts_with("lease_") {
            state.get_lease_by_id(&entry.session_id)
        } else {
            None
        };
        return Ok(ReverseProxyAuth::Placeholder(entry, lease));
    }

    if require_auth {
        Err((
            StatusCode::UNAUTHORIZED,
            "missing Bearer or placeholder token (use lease token, ~/.agent-secrets/agent.token, or session placeholder)".into(),
        ))
    } else {
        Ok(ReverseProxyAuth::Broker(None))
    }
}

/// Middleware enforcing configured gateway `Host` allowlist, browser `Origin` rejection
/// (anti-CSRF/DNS-rebinding), and Bearer/placeholder authentication on the TCP Agent listener.
async fn tcp_security_guard(
    State(state): State<DaemonState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    // 1-2. Reject browser Origin headers (CSRF) and non-allowed Host headers (DNS rebinding).
    if let Err((status, msg)) =
        check_gateway_host_and_origin(req.headers(), &state.allowed_gateway_hosts)
    {
        return err_resp(status, msg);
    }

    // 3. `/healthz` is readable on allowed gateway hosts without a token for readiness probes.
    let path = req.uri().path();
    if path == "/healthz" {
        return next.run(req).await;
    }

    // 4. Reverse proxy routes accept either broker/lease Bearer tokens OR a placeholder token
    // strictly bound to the exact `{secret_id}` in `/v1/proxy/{secret_id}/...` (including
    // SDK-specific headers such as `x-api-key` for Anthropic or `x-goog-api-key` for Gemini).
    if let Some(target_secret_id) = extract_proxy_secret_id(path) {
        return match authenticate_reverse_proxy(
            &state,
            target_secret_id,
            req.headers(),
            req.uri().query(),
            true,
            true,
        ) {
            Ok(_) => next.run(req).await,
            Err((status, msg)) => err_resp(status, msg),
        };
    }

    // 5. All other routes require a valid Bearer token (local agent token in local mode,
    //    or an active scoped lease token).
    let Some(token) = extract_bearer(req.headers()) else {
        return err_resp(
            StatusCode::UNAUTHORIZED,
            "missing Bearer token (use lease token or ~/.agent-secrets/agent.token)",
        );
    };

    if !state.cloud_sidecar && token == state.default_tcp_token {
        return next.run(req).await;
    }
    if state.resolve_lease(Some(&token)).is_ok() {
        return next.run(req).await;
    }

    err_resp(StatusCode::UNAUTHORIZED, "invalid or expired bearer token")
}

/// Middleware protecting a TCP Admin control-plane listener (used in `--cloud-sidecar` mode).
/// Unconditionally rejects browser `Origin` headers and requires a constant-time Bearer match.
async fn admin_tcp_auth_guard(
    State(expected_token): State<SecretString>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if req.headers().contains_key(http::header::ORIGIN) {
        return err_resp(
            StatusCode::FORBIDDEN,
            "cross-origin browser requests are blocked on admin plane",
        );
    }
    let Some(presented) = extract_bearer(req.headers()) else {
        return err_resp(StatusCode::UNAUTHORIZED, "missing admin Bearer token");
    };
    if !constant_time_token_eq(&presented, expected_token.expose_secret()) {
        return err_resp(StatusCode::UNAUTHORIZED, "invalid admin Bearer token");
    }
    next.run(req).await
}

// ---------- Agent Plane Handlers ----------

async fn healthz(State(state): State<DaemonState>) -> Response {
    let h = state.health();
    if state.cloud_sidecar && h.panic_locked {
        (StatusCode::SERVICE_UNAVAILABLE, Json(h)).into_response()
    } else {
        (StatusCode::OK, Json(h)).into_response()
    }
}

async fn admin_healthz(State(state): State<DaemonState>) -> Json<crate::state::HealthResponse> {
    Json(state.health())
}

async fn agent_list_secrets(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(filter): Query<SecretListFilter>,
) -> Response {
    let token = extract_bearer(&headers);
    let lease = match state.resolve_lease(token.as_deref()) {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::UNAUTHORIZED, e),
    };
    let items = state.list_secrets_filtered(&filter, lease.as_ref());
    Json(items).into_response()
}

async fn agent_describe_secret(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let token = extract_bearer(&headers);
    let lease = match state.resolve_lease(token.as_deref()) {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::UNAUTHORIZED, e),
    };
    match state.get_secret_meta(&id, lease.as_ref()) {
        Some(meta) => Json(meta).into_response(),
        None => err_resp(StatusCode::NOT_FOUND, format!("secret '{id}' not found")),
    }
}

async fn agent_list_profiles(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    let token = extract_bearer(&headers);
    let lease = match state.resolve_lease(token.as_deref()) {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::UNAUTHORIZED, e),
    };
    Json(state.list_profiles_filtered(lease.as_ref())).into_response()
}

async fn agent_http_broker(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<BrokerHttpRequest>,
) -> Response {
    let token = extract_bearer(&headers);
    let lease = match state.resolve_lease(token.as_deref()) {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::UNAUTHORIZED, e),
    };
    let session_id = lease
        .as_ref()
        .map(|l| l.id.clone())
        .unwrap_or_else(|| "local".into());
    let caller = caller_from_headers(&headers, session_id, "agent-http");
    match state.http_for_caller(&req, lease.as_ref(), &caller).await {
        Ok(resp) => Json(resp).into_response(),
        Err(msg) => {
            let status = if msg.starts_with("policy denied:") {
                StatusCode::FORBIDDEN
            } else if msg.contains("not found") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_GATEWAY
            };
            err_resp(status, msg)
        }
    }
}

#[derive(Debug, Deserialize)]
struct SignApiRequest {
    secret_id: String,
    algorithm: SignAlgorithm,
    #[serde(default)]
    encoding: SignatureEncoding,
    payload: String,
}

async fn agent_sign(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<SignApiRequest>,
) -> Response {
    let token = extract_bearer(&headers);
    let lease = match state.resolve_lease(token.as_deref()) {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::UNAUTHORIZED, e),
    };
    let session_id = lease
        .as_ref()
        .map(|l| l.id.clone())
        .unwrap_or_else(|| "local".into());
    let caller = caller_from_headers(&headers, session_id, "agent-sign");
    match state.sign_for_caller(
        &req.secret_id,
        req.algorithm,
        req.encoding,
        &req.payload,
        lease.as_ref(),
        &caller,
    ) {
        Ok(out) => Json(out).into_response(),
        Err(msg) => err_resp(StatusCode::FORBIDDEN, msg),
    }
}

async fn agent_exec(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<ExecRequest>,
) -> Response {
    let token = extract_bearer(&headers);
    let lease = match state.resolve_lease(token.as_deref()) {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::UNAUTHORIZED, e),
    };
    let session_id = lease
        .as_ref()
        .map(|l| l.id.clone())
        .unwrap_or_else(|| "local".into());
    let caller = caller_from_headers(&headers, session_id, "agent-exec");
    match state.exec_for_caller(&req, lease.as_ref(), &caller).await {
        Ok(resp) => Json(resp).into_response(),
        Err(msg) => {
            let status = if msg.starts_with("policy denied:") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            err_resp(status, msg)
        }
    }
}

async fn agent_verify_token(State(state): State<DaemonState>, headers: HeaderMap) -> Response {
    let Some(token) = extract_bearer(&headers) else {
        return err_resp(
            StatusCode::UNAUTHORIZED,
            "missing Bearer token (use lease token or ~/.agent-secrets/agent.token)",
        );
    };
    match state.resolve_lease(Some(&token)) {
        Ok(lease) => Json(serde_json::json!({
            "valid": true,
            "lease_id": lease.map(|l| l.id)
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::UNAUTHORIZED, e),
    }
}

async fn agent_render(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<RenderExecRequest>,
) -> Response {
    let token = extract_bearer(&headers);
    let lease = match state.resolve_lease(token.as_deref()) {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::UNAUTHORIZED, e),
    };
    let session_id = lease
        .as_ref()
        .map(|l| l.id.clone())
        .unwrap_or_else(|| "local".into());
    let caller = caller_from_headers(&headers, session_id, "agent-render");
    match state.render_for_caller(&req, lease.as_ref(), &caller).await {
        Ok(resp) => Json(resp).into_response(),
        Err(msg) => {
            let status = if msg.starts_with("policy denied:") {
                StatusCode::FORBIDDEN
            } else if msg.contains("not found") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            err_resp(status, msg)
        }
    }
}

#[derive(Debug, Deserialize)]
struct CheckApiQuery {
    #[serde(default)]
    secret_id: Option<String>,
}

async fn agent_check(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<CheckApiQuery>,
) -> Response {
    let token = extract_bearer(&headers);
    let lease = match state.resolve_lease(token.as_deref()) {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::UNAUTHORIZED, e),
    };
    let session_id = lease
        .as_ref()
        .map(|l| l.id.clone())
        .unwrap_or_else(|| "local".into());
    let caller = caller_from_headers(&headers, session_id, "agent-check");
    match state
        .check_for_caller(q.secret_id.as_deref(), lease.as_ref(), &caller)
        .await
    {
        Ok(res) => Json(res).into_response(),
        Err(msg) => err_resp(StatusCode::NOT_FOUND, msg),
    }
}

#[derive(Debug, Deserialize)]
struct MintPlaceholdersReq {
    secrets: Vec<String>,
}

async fn agent_mint_placeholders(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<MintPlaceholdersReq>,
) -> Response {
    let token = extract_bearer(&headers);
    let lease = match state.resolve_lease(token.as_deref()) {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::UNAUTHORIZED, e),
    };
    let session_id = lease
        .as_ref()
        .map(|l| l.id.clone())
        .unwrap_or_else(|| "local".into());
    let caller = caller_from_headers(&headers, session_id, "agent-env");
    match state.mint_placeholders_for_env(&req.secrets, lease.as_ref(), &caller) {
        Ok(out) => Json(out).into_response(),
        Err(msg) => err_resp(StatusCode::BAD_REQUEST, msg),
    }
}

#[derive(Debug, Deserialize)]
struct AuditQueryParams {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    secret_id: Option<String>,
    #[serde(default)]
    denied_only: Option<bool>,
}

async fn agent_audit(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<AuditQueryParams>,
) -> Response {
    let token = extract_bearer(&headers);
    let lease = match state.resolve_lease(token.as_deref()) {
        Ok(l) => l,
        Err(e) => return err_resp(StatusCode::UNAUTHORIZED, e),
    };
    let filter = AuditFilter {
        limit: q.limit.unwrap_or(50),
        secret_id: q.secret_id,
        session_id: lease.map(|l| l.id),
        denied_only: q.denied_only.unwrap_or(false),
    };
    match state.audit.query(&filter) {
        Ok(entries) => Json(entries).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn agent_reverse_proxy(
    State(state): State<DaemonState>,
    AxumPath((secret_id, tail)): AxumPath<(String, String)>,
    method: Method,
    req: Request<Body>,
) -> Response {
    let headers = req.headers().clone();
    let query = req.uri().query().map(str::to_string);
    let auth = match authenticate_reverse_proxy(
        &state,
        &secret_id,
        &headers,
        query.as_deref(),
        false,
        true,
    ) {
        Ok(a) => a,
        Err((status, msg)) => return err_resp(status, msg),
    };
    let (lease, session_id, default_caller) = match auth {
        ReverseProxyAuth::Broker(l) => {
            let sid = l
                .as_ref()
                .map(|x| x.id.clone())
                .unwrap_or_else(|| "local".into());
            (l, sid, "reverse-proxy".to_string())
        }
        ReverseProxyAuth::Placeholder(entry, l) => (l, entry.session_id, entry.caller),
    };
    let Some(meta) = state.get_secret_meta(&secret_id, lease.as_ref()) else {
        return err_resp(
            StatusCode::NOT_FOUND,
            format!("secret '{secret_id}' not found"),
        );
    };
    let body_bytes = match axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024).await {
        Ok(b) => b.to_vec(),
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("body read error: {e}")),
    };
    let caller = caller_from_headers(&headers, session_id, &default_caller);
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
        lease.as_ref(),
        state.is_panic_locked(),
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
            builder
                .body(Body::from_stream(outcome.body_stream))
                .unwrap_or_else(|_| {
                    err_resp(StatusCode::INTERNAL_SERVER_ERROR, "response build error")
                })
        }
        Err(err) => {
            let msg = err.to_string();
            let status = if msg.starts_with("policy denied:") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_GATEWAY
            };
            err_resp(status, msg)
        }
    }
}

async fn agent_reverse_proxy_root(
    State(state): State<DaemonState>,
    AxumPath(secret_id): AxumPath<String>,
    method: Method,
    req: Request<Body>,
) -> Response {
    agent_reverse_proxy(
        State(state),
        AxumPath((secret_id, String::new())),
        method,
        req,
    )
    .await
}

// ---------- Admin Plane Handlers (UDS ONLY — never bound to TCP) ----------

#[derive(Debug, Serialize, Deserialize)]
pub struct ImportRequest {
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ImportResponse {
    pub total_in_file: usize,
    pub newly_inferred: Vec<SecretMeta>,
    pub dry_run: bool,
}

async fn admin_import(
    State(state): State<DaemonState>,
    Json(req): Json<ImportRequest>,
) -> Response {
    if let Err(e) = state.store.reload() {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let keys = state.store.keys();
    let total_in_file = keys.len();
    let newly_inferred = if req.dry_run {
        let reg = state.registry.read().expect("registry lock");
        keys.iter()
            .filter(|k| !reg.data.secrets.contains_key(*k))
            .map(|k| infer_secret_meta(k))
            .collect()
    } else {
        let mut reg = state.registry.write().expect("registry lock");
        let added = reg.sync_keys(&keys);
        if let Err(e) = reg.save() {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        drop(reg);
        state.notify_catalog_changed();
        added
    };
    Json(ImportResponse {
        total_in_file,
        newly_inferred,
        dry_run: req.dry_run,
    })
    .into_response()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UpsertSecretRequest {
    pub id: String,
    pub value: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub inject: Option<InjectionSpec>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub projects: Vec<String>,
}

async fn admin_upsert_secret(
    State(state): State<DaemonState>,
    Json(req): Json<UpsertSecretRequest>,
) -> Response {
    if let Err(e) = validate_key_name(&req.id) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    if let Err(e) = state.store.set(&req.id, SecretString::from(req.value)) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }
    let meta = {
        let mut reg = state.registry.write().expect("registry lock");
        let entry = reg
            .data
            .secrets
            .entry(req.id.clone())
            .or_insert_with(|| infer_secret_meta(&req.id));
        if let Some(host) = req.host {
            if !entry.binding.allowed_hosts.contains(&host) {
                entry.binding.allowed_hosts.push(host.clone());
            }
            if entry.binding.base_url.is_none() {
                entry.binding.base_url = Some(format!("https://{}", host.trim_start_matches("*.")));
            }
        }
        if let Some(inject) = req.inject {
            entry.binding.injection = inject;
        }
        if let Some(desc) = req.description {
            entry.description = desc;
        }
        for t in req.tags {
            if !entry.tags.contains(&t) {
                entry.tags.push(t);
            }
        }
        for p in req.projects {
            if !entry.projects.contains(&p) {
                entry.projects.push(p);
            }
        }
        entry.lifecycle.updated_at = Utc::now();
        let cloned = entry.clone();
        if let Err(e) = reg.save() {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        cloned
    };
    state.notify_catalog_changed();
    let _ = state.audit.record(NewAuditEvent {
        session_id: "admin".into(),
        caller: "admin".into(),
        pid: None,
        secret_id: Some(req.id),
        action: "admin_set".into(),
        target_host: None,
        method: None,
        path: None,
        decision: AuditDecision::Allow,
        reason: "secret updated in ~/.secrets".into(),
        status_code: None,
        scrubbed_count: 0,
        latency_ms: 0,
    });
    Json(meta).into_response()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RotateSecretRequest {
    pub new_value: String,
    #[serde(default)]
    pub skip_check: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RotateSecretResponse {
    pub id: String,
    pub version: u64,
    pub healthcheck_ran: bool,
    pub rollback_available: bool,
}

async fn admin_rotate_secret(
    State(state): State<DaemonState>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<RotateSecretRequest>,
) -> Response {
    let old_val = state.store.get(&id);
    let meta = match state.get_secret_meta(&id, None) {
        Some(m) => m,
        None => return err_resp(StatusCode::NOT_FOUND, format!("secret '{id}' not found")),
    };

    // Temporarily validate via healthcheck if configured and not skipped.
    let mut healthcheck_ran = false;
    if !req.skip_check && meta.healthcheck.is_some() {
        healthcheck_ran = true;
        // Stage in a strictly in-memory store for pre-commit verification (zero disk writes).
        let staged = secrets_store::SecretStore::in_memory();
        if let Err(e) = staged.set(&id, SecretString::from(req.new_value.clone())) {
            return err_resp(StatusCode::BAD_REQUEST, e.to_string());
        }
        let scrubber = secrets_scrubber::Scrubber::from_secrets(&staged.all_for_scrubbing());
        let caller = CallerContext {
            session_id: "admin".into(),
            caller: "admin-rotate".into(),
            pid: None,
        };
        let check = run_healthcheck(
            &meta,
            &staged,
            &scrubber,
            &state.audit,
            None,
            false,
            &caller,
            state.upstream_extra_ca_pem.as_deref(),
        )
        .await;
        if !check.valid {
            return err_resp(
                StatusCode::BAD_REQUEST,
                format!(
                    "pre-commit healthcheck failed ({}); rotation aborted (use --skip-check to override)",
                    check.detail
                ),
            );
        }
    }

    if let Some(prev) = old_val {
        state
            .previous_values
            .write()
            .expect("prev lock")
            .insert(id.clone(), prev);
    }

    if let Err(e) = state.store.set(&id, SecretString::from(req.new_value)) {
        return err_resp(StatusCode::BAD_REQUEST, e.to_string());
    }

    let version = {
        let mut reg = state.registry.write().expect("registry lock");
        let entry = reg
            .data
            .secrets
            .entry(id.clone())
            .or_insert_with(|| infer_secret_meta(&id));
        let now = Utc::now();
        entry.lifecycle.version += 1;
        entry.lifecycle.rotated_at = Some(now);
        entry.lifecycle.updated_at = now;
        if let Some(days) = entry.lifecycle.rotation_interval_days {
            entry.lifecycle.expires_at = Some(now + Duration::days(i64::from(days)));
        }
        let v = entry.lifecycle.version;
        let _ = reg.save();
        v
    };
    state.notify_catalog_changed();

    let _ = state.audit.record(NewAuditEvent {
        session_id: "admin".into(),
        caller: "admin".into(),
        pid: None,
        secret_id: Some(id.clone()),
        action: "admin_rotate".into(),
        target_host: None,
        method: None,
        path: None,
        decision: AuditDecision::Allow,
        reason: format!("rotated to version {version}"),
        status_code: None,
        scrubbed_count: 0,
        latency_ms: 0,
    });

    Json(RotateSecretResponse {
        id,
        version,
        healthcheck_ran,
        rollback_available: true,
    })
    .into_response()
}

async fn admin_rollback_secret(
    State(state): State<DaemonState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let prev = state
        .previous_values
        .write()
        .expect("prev lock")
        .remove(&id);
    let Some(prev_secret) = prev else {
        return err_resp(
            StatusCode::NOT_FOUND,
            format!("no rollback slot available for '{id}'"),
        );
    };
    if let Err(e) = state.store.set(&id, prev_secret) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    state.notify_catalog_changed();
    Json(serde_json::json!({ "id": id, "rolled_back": true })).into_response()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SetStatusRequest {
    pub status: SecretStatus,
    #[serde(default)]
    pub replaced_by: Option<String>,
}

async fn admin_set_status(
    State(state): State<DaemonState>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<SetStatusRequest>,
) -> Response {
    let updated = {
        let mut reg = state.registry.write().expect("registry lock");
        let Some(entry) = reg.data.secrets.get_mut(&id) else {
            return err_resp(StatusCode::NOT_FOUND, format!("secret '{id}' not found"));
        };
        entry.lifecycle.status = req.status;
        if req.status == SecretStatus::Deprecated {
            entry.lifecycle.replaced_by = req.replaced_by;
        }
        entry.lifecycle.updated_at = Utc::now();
        let meta_clone = entry.clone();

        // If disabled or revoked, invalidate active placeholders for this secret.
        if matches!(req.status, SecretStatus::Disabled | SecretStatus::Revoked) {
            state.placeholders.revoke_by_secret(&id);
        }

        // If revoked, also revoke active leases explicitly referencing this secret.
        if req.status == SecretStatus::Revoked {
            for lease in reg.data.leases.values_mut() {
                if lease.secrets.iter().any(|s| s == &id) {
                    lease.revoked = true;
                    state.placeholders.revoke_by_session(&lease.id);
                }
            }
        }
        if let Err(e) = reg.save() {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        meta_clone
    };
    state.notify_catalog_changed();
    Json(updated).into_response()
}

async fn admin_delete_secret(
    State(state): State<DaemonState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    state.placeholders.revoke_by_secret(&id);
    let removed_store = match state.store.remove(&id) {
        Ok(b) => b,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let removed_reg = {
        let mut reg = state.registry.write().expect("registry lock");
        let r = reg.data.secrets.remove(&id).is_some();
        let _ = reg.save();
        r
    };
    state.notify_catalog_changed();
    Json(serde_json::json!({
        "id": id,
        "removed_from_store": removed_store,
        "removed_from_registry": removed_reg
    }))
    .into_response()
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct UpdatePolicyRequest {
    #[serde(default)]
    pub add_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_hosts: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_methods: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_paths: Option<Vec<String>>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub injection: Option<InjectionSpec>,
    #[serde(default)]
    pub allow_raw_exec: Option<bool>,
    #[serde(default)]
    pub allowed_commands: Option<Vec<String>>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub projects: Option<Vec<String>>,
    #[serde(default)]
    pub rotation_interval_days: Option<u32>,
    #[serde(default)]
    pub healthcheck: Option<HealthcheckConfig>,
}

async fn admin_update_policy(
    State(state): State<DaemonState>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<UpdatePolicyRequest>,
) -> Response {
    let updated = {
        let mut reg = state.registry.write().expect("registry lock");
        let Some(entry) = reg.data.secrets.get_mut(&id) else {
            return err_resp(StatusCode::NOT_FOUND, format!("secret '{id}' not found"));
        };
        if let Some(hosts) = req.allowed_hosts {
            entry.binding.allowed_hosts = hosts;
        }
        for h in req.add_hosts {
            if !entry.binding.allowed_hosts.contains(&h) {
                entry.binding.allowed_hosts.push(h.clone());
            }
            if entry.binding.base_url.is_none() {
                entry.binding.base_url = Some(format!("https://{}", h.trim_start_matches("*.")));
            }
        }
        if let Some(methods) = req.allowed_methods {
            entry.binding.allowed_methods = methods;
        }
        if let Some(paths) = req.allowed_paths {
            entry.binding.allowed_paths = paths;
        }
        if let Some(base) = req.base_url {
            entry.binding.base_url = Some(base);
        }
        if let Some(inj) = req.injection {
            entry.binding.injection = inj;
        }
        if let Some(raw) = req.allow_raw_exec {
            entry.binding.allow_raw_exec = raw;
        }
        if let Some(cmds) = req.allowed_commands {
            entry.binding.allowed_commands = cmds;
        }
        if let Some(desc) = req.description {
            entry.description = desc;
        }
        if let Some(tags) = req.tags {
            entry.tags = tags;
        }
        if let Some(projects) = req.projects {
            entry.projects = projects;
        }
        if let Some(days) = req.rotation_interval_days {
            entry.lifecycle.rotation_interval_days = Some(days);
            entry.lifecycle.expires_at = Some(Utc::now() + Duration::days(i64::from(days)));
        }
        if let Some(hc) = req.healthcheck {
            entry.healthcheck = Some(hc);
        }
        entry.lifecycle.updated_at = Utc::now();
        let cloned = entry.clone();
        if let Err(e) = reg.save() {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        cloned
    };
    state.notify_catalog_changed();
    Json(updated).into_response()
}

async fn admin_upsert_profile(
    State(state): State<DaemonState>,
    Json(profile): Json<ExecProfile>,
) -> Response {
    let mut reg = state.registry.write().expect("registry lock");
    reg.data
        .profiles
        .insert(profile.name.clone(), profile.clone());
    if let Err(e) = reg.save() {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    drop(reg);
    state.notify_catalog_changed();
    Json(profile).into_response()
}

async fn admin_delete_profile(
    State(state): State<DaemonState>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let mut reg = state.registry.write().expect("registry lock");
    let removed = reg.data.profiles.remove(&name).is_some();
    let _ = reg.save();
    drop(reg);
    state.notify_catalog_changed();
    Json(serde_json::json!({ "name": name, "removed": removed })).into_response()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateLeaseRequest {
    pub caller: String,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub allowed_modes: Vec<AccessMode>,
    #[serde(default = "default_lease_ttl")]
    pub ttl_secs: i64,
}

fn default_lease_ttl() -> i64 {
    7200
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateLeaseResponse {
    pub lease: LeaseSummary,
    pub token: String,
}

async fn admin_create_lease(
    State(state): State<DaemonState>,
    Json(req): Json<CreateLeaseRequest>,
) -> Response {
    match state.mint_lease(
        req.caller,
        req.project,
        req.secrets,
        req.allowed_modes,
        req.ttl_secs,
    ) {
        Ok((lease, token)) => Json(CreateLeaseResponse { lease, token }).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn admin_list_leases(State(state): State<DaemonState>) -> Json<Vec<LeaseSummary>> {
    let reg = state.registry.read().expect("registry lock");
    let list = reg.data.leases.values().map(|l| l.sanitized()).collect();
    Json(list)
}

async fn admin_revoke_lease(
    State(state): State<DaemonState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let mut reg = state.registry.write().expect("registry lock");
    let Some(lease) = reg.data.leases.get_mut(&id) else {
        return err_resp(StatusCode::NOT_FOUND, format!("lease '{id}' not found"));
    };
    lease.revoked = true;
    state.placeholders.revoke_by_session(&id);
    let summary = lease.sanitized();
    let _ = reg.save();
    Json(summary).into_response()
}

async fn admin_panic(State(state): State<DaemonState>) -> Json<serde_json::Value> {
    let revoked = state.panic_lock();
    Json(serde_json::json!({
        "panic_locked": true,
        "revoked_leases": revoked
    }))
}

async fn admin_unpanic(State(state): State<DaemonState>) -> Json<serde_json::Value> {
    state.unpanic();
    Json(serde_json::json!({ "panic_locked": false }))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RevealResponse {
    pub id: String,
    pub value: String,
}

async fn admin_reveal(
    State(state): State<DaemonState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Some(val) = state.store.get(&id) else {
        return err_resp(StatusCode::NOT_FOUND, format!("secret '{id}' not found"));
    };
    let _ = state.audit.record(NewAuditEvent {
        session_id: "admin".into(),
        caller: "human-reveal".into(),
        pid: None,
        secret_id: Some(id.clone()),
        action: "admin_reveal".into(),
        target_host: None,
        method: None,
        path: None,
        decision: AuditDecision::Allow,
        reason: "break-glass human reveal via admin socket".into(),
        status_code: None,
        scrubbed_count: 0,
        latency_ms: 0,
    });
    Json(RevealResponse {
        id,
        value: val.expose_secret().to_string(),
    })
    .into_response()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GitCredentialRequest {
    pub host: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GitCredentialResponse {
    pub found: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<String>,
}

async fn admin_git_credential(
    State(state): State<DaemonState>,
    Json(req): Json<GitCredentialRequest>,
) -> Response {
    let host = req.host.trim().to_string();
    if host.is_empty() {
        return Json(GitCredentialResponse {
            found: false,
            username: None,
            password: None,
            secret_id: None,
        })
        .into_response();
    }
    if state.is_panic_locked() {
        let _ = state.audit.record(NewAuditEvent {
            session_id: "admin".into(),
            caller: "git-credential".into(),
            pid: None,
            secret_id: None,
            action: "git_credential".into(),
            target_host: Some(host),
            method: Some("get".into()),
            path: None,
            decision: AuditDecision::Deny,
            reason: "daemon is locked by panic killswitch".into(),
            status_code: Some(403),
            scrubbed_count: 0,
            latency_ms: 0,
        });
        return err_resp(
            StatusCode::FORBIDDEN,
            "daemon is locked by panic killswitch",
        );
    }

    let metas = state.all_secret_metas();
    for meta in metas.values() {
        let is_git_provider = matches!(meta.provider.as_str(), "github" | "gitlab" | "bitbucket")
            || meta
                .tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case("git") || t.eq_ignore_ascii_case("scm"));
        if !is_git_provider {
            continue;
        }
        if meta.lifecycle.status != SecretStatus::Active
            && meta.lifecycle.status != SecretStatus::Deprecated
        {
            continue;
        }
        if meta.is_expired() {
            continue;
        }
        if !secrets_policy::host_matches_allowlist(&host, &meta.binding.allowed_hosts) {
            continue;
        }
        if let Some(secret) = state.store.get(&meta.id) {
            let username = match &meta.binding.injection {
                InjectionSpec::Basic { username } => username.clone(),
                _ => match meta.provider.as_str() {
                    "gitlab" => "oauth2".to_string(),
                    "bitbucket" => "x-token-auth".to_string(),
                    _ => "x-access-token".to_string(),
                },
            };
            let _ = state.audit.record(NewAuditEvent {
                session_id: "admin".into(),
                caller: "git-credential".into(),
                pid: None,
                secret_id: Some(meta.id.clone()),
                action: "git_credential".into(),
                target_host: Some(host),
                method: Some("get".into()),
                path: None,
                decision: AuditDecision::Allow,
                reason: format!("issued git credential via provider '{}'", meta.provider),
                status_code: Some(200),
                scrubbed_count: 0,
                latency_ms: 0,
            });
            return Json(GitCredentialResponse {
                found: true,
                username: Some(username),
                password: Some(secret.expose_secret().to_string()),
                secret_id: Some(meta.id.clone()),
            })
            .into_response();
        }
    }

    Json(GitCredentialResponse {
        found: false,
        username: None,
        password: None,
        secret_id: None,
    })
    .into_response()
}

async fn admin_verify_audit(State(state): State<DaemonState>) -> Response {
    match state.audit.verify_chain() {
        Ok(v) => Json::<ChainVerification>(v).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn admin_reload(State(state): State<DaemonState>) -> Response {
    if let Err(e) = state.store.reload() {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Err(e) = state.reload_registry_from_disk() {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    Json(serde_json::json!({
        "reloaded": true,
        "secrets_count": state.store.len()
    }))
    .into_response()
}

async fn admin_shutdown(State(state): State<DaemonState>) -> Json<serde_json::Value> {
    let shutdown = state.shutdown.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        shutdown.cancel();
    });
    Json(serde_json::json!({ "shutting_down": true }))
}

// ---------- Cloud Session & Live Debug Admin Handlers ----------

fn session_err_resp(err: SessionError) -> Response {
    let status = match &err {
        SessionError::PanicLocked(_) => StatusCode::FORBIDDEN,
        SessionError::BadRequest(_) => StatusCode::BAD_REQUEST,
        SessionError::Conflict(_) => StatusCode::CONFLICT,
        SessionError::NotFound(_) => StatusCode::NOT_FOUND,
        SessionError::Expired(_) => StatusCode::GONE,
        SessionError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err_resp(status, err.to_string())
}

async fn admin_list_sessions(State(state): State<DaemonState>) -> Response {
    let _ = state.reap_expired_sessions();
    Json(state.list_cloud_sessions()).into_response()
}

async fn admin_seed_session(
    State(state): State<DaemonState>,
    Json(req): Json<SeedSessionRequest>,
) -> Response {
    match state.seed_session(req) {
        Ok(resp) => (StatusCode::CREATED, Json(resp)).into_response(),
        Err(err) => session_err_resp(err),
    }
}

async fn admin_rotate_session_secret(
    State(state): State<DaemonState>,
    AxumPath((session_id, key)): AxumPath<(String, String)>,
    Json(req): Json<RotateSessionSecretRequest>,
) -> Response {
    match state.rotate_session_secret(&session_id, &key, req) {
        Ok(resp) => Json(resp).into_response(),
        Err(err) => session_err_resp(err),
    }
}

async fn admin_wipe_session(
    State(state): State<DaemonState>,
    AxumPath(session_id): AxumPath<String>,
) -> Response {
    Json(state.wipe_session(&session_id)).into_response()
}

async fn admin_get_debug(State(state): State<DaemonState>) -> Response {
    Json(state.debug_response()).into_response()
}

async fn admin_toggle_debug(
    State(state): State<DaemonState>,
    Json(req): Json<DebugToggleRequest>,
) -> Response {
    let enabled = state.set_debug_enabled(req.enabled);
    Json(DebugToggleResponse { enabled }).into_response()
}

#[derive(Debug, Deserialize)]
struct AuditStreamQuery {
    #[serde(default)]
    backfill: Option<usize>,
}

async fn admin_audit_stream(
    State(state): State<DaemonState>,
    Query(q): Query<AuditStreamQuery>,
) -> Response {
    let rx = state.audit_tx.subscribe();
    let backfill_entries: Vec<AuditEntry> = match q.backfill.filter(|n| *n > 0) {
        Some(limit) => state
            .audit
            .query(&AuditFilter {
                limit: limit.min(500),
                ..Default::default()
            })
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let last_backfill_seq = backfill_entries.last().map(|e| e.seq).unwrap_or(0);
    let shutdown = state.shutdown.clone();

    let stream = futures::stream::unfold(
        (
            backfill_entries.into_iter(),
            rx,
            shutdown,
            last_backfill_seq,
        ),
        |(mut backfill, mut rx, shutdown, last_seq)| async move {
            if let Some(entry) = backfill.next() {
                let json = serde_json::to_string(&entry).unwrap_or_else(|_| "{}".into());
                let frame = format!("event: audit\ndata: {json}\n\n");
                return Some((
                    Ok::<Bytes, std::io::Error>(Bytes::from(frame)),
                    (backfill, rx, shutdown, last_seq),
                ));
            }
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return None,
                    res = rx.recv() => match res {
                        Ok(entry) => {
                            if entry.seq <= last_seq {
                                continue;
                            }
                            let json = serde_json::to_string(&entry).unwrap_or_else(|_| "{}".into());
                            let frame = format!("event: audit\ndata: {json}\n\n");
                            return Some((
                                Ok(Bytes::from(frame)),
                                (backfill, rx, shutdown, entry.seq),
                            ));
                        }
                        Err(RecvError::Lagged(skipped)) => {
                            let frame = format!(
                                "event: lagged\ndata: {{\"skipped\":{skipped}}}\n\n"
                            );
                            return Some((
                                Ok(Bytes::from(frame)),
                                (backfill, rx, shutdown, last_seq),
                            ));
                        }
                        Err(RecvError::Closed) => return None,
                    }
                }
            }
        },
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "text/event-stream")
        .header(http::header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "stream build error"))
}

// ---------- Routers & Auto HTTP/2 + HTTP/1.1 Listeners ----------

pub fn build_agent_router(state: DaemonState, with_tcp_guard: bool) -> Router {
    let mcp_service =
        build_streamable_http_service(Arc::new(state.clone()), state.shutdown.clone());

    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/auth/verify", get(agent_verify_token))
        .route("/v1/secrets", get(agent_list_secrets))
        .route("/v1/secrets/{id}", get(agent_describe_secret))
        .route("/v1/profiles", get(agent_list_profiles))
        .route("/v1/http", post(agent_http_broker))
        .route("/v1/sign", post(agent_sign))
        .route("/v1/exec", post(agent_exec))
        .route("/v1/render", post(agent_render))
        .route("/v1/check", post(agent_check).get(agent_check))
        .route("/v1/placeholders", post(agent_mint_placeholders))
        .route("/v1/audit", get(agent_audit))
        .route("/v1/proxy/{secret_id}", any(agent_reverse_proxy_root))
        .route("/v1/proxy/{secret_id}/{*tail}", any(agent_reverse_proxy))
        .nest_service("/mcp", mcp_service)
        .with_state(state.clone());

    if with_tcp_guard {
        router.layer(middleware::from_fn_with_state(state, tcp_security_guard))
    } else {
        router
    }
}

pub fn build_admin_router(state: DaemonState) -> Router {
    Router::new()
        .route("/healthz", get(admin_healthz))
        .route("/admin/v1/import", post(admin_import))
        .route("/admin/v1/secrets", post(admin_upsert_secret))
        .route("/admin/v1/secrets/{id}", delete(admin_delete_secret))
        .route("/admin/v1/secrets/{id}/rotate", post(admin_rotate_secret))
        .route(
            "/admin/v1/secrets/{id}/rollback",
            post(admin_rollback_secret),
        )
        .route("/admin/v1/secrets/{id}/status", post(admin_set_status))
        .route("/admin/v1/secrets/{id}/policy", post(admin_update_policy))
        .route("/admin/v1/profiles", post(admin_upsert_profile))
        .route("/admin/v1/profiles/{name}", delete(admin_delete_profile))
        .route(
            "/admin/v1/leases",
            get(admin_list_leases).post(admin_create_lease),
        )
        .route("/admin/v1/leases/{id}", delete(admin_revoke_lease))
        .route(
            "/admin/v1/sessions",
            get(admin_list_sessions).post(admin_seed_session),
        )
        .route(
            "/admin/v1/sessions/{session_id}",
            delete(admin_wipe_session),
        )
        .route(
            "/admin/v1/sessions/{session_id}/secrets/{key}",
            put(admin_rotate_session_secret),
        )
        .route("/admin/v1/debug", get(admin_get_debug))
        .route("/admin/v1/debug/toggle", post(admin_toggle_debug))
        .route("/admin/v1/audit/stream", get(admin_audit_stream))
        .route("/admin/v1/panic", post(admin_panic))
        .route("/admin/v1/unpanic", post(admin_unpanic))
        .route("/admin/v1/reveal/{id}", post(admin_reveal))
        .route("/admin/v1/git-credential", post(admin_git_credential))
        .route("/admin/v1/audit/verify", get(admin_verify_audit))
        .route("/admin/v1/reload", post(admin_reload))
        .route("/admin/v1/shutdown", post(admin_shutdown))
        .with_state(state)
}

pub fn build_admin_router_with_bearer_auth(
    state: DaemonState,
    bearer_token: SecretString,
) -> Router {
    build_admin_router(state).layer(middleware::from_fn_with_state(
        bearer_token,
        admin_tcp_auth_guard,
    ))
}

async fn serve_router_tcp_h2_auto(
    listener: TcpListener,
    router: Router,
    shutdown: CancellationToken,
) {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accept = listener.accept() => {
                let (stream, _) = match accept {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "TCP accept error");
                        continue;
                    }
                };
                let app = router.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = TowerToHyperService::new(app);
                    let _ = hyper_auto::Builder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, service)
                        .await;
                });
            }
        }
    }
}

async fn serve_router_uds_h2_auto(
    listener: UnixListener,
    router: Router,
    shutdown: CancellationToken,
) {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accept = listener.accept() => {
                let (stream, _) = match accept {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "UDS accept error");
                        continue;
                    }
                };
                let app = router.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = TowerToHyperService::new(app);
                    let _ = hyper_auto::Builder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, service)
                        .await;
                });
            }
        }
    }
}

fn bind_secure_uds(path: &Path) -> anyhow::Result<UnixListener> {
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(listener)
}

pub struct RunningDaemon {
    pub state: DaemonState,
    pub http_addr: SocketAddr,
    pub mitm_addr: SocketAddr,
    handles: Vec<JoinHandle<()>>,
    _store_watcher: Option<secrets_store::WatcherHandle>,
    _reg_watcher: Option<notify::RecommendedWatcher>,
}

impl RunningDaemon {
    pub fn shutdown(&self) {
        self.state.shutdown.cancel();
    }

    pub async fn wait(self) {
        for h in self.handles {
            let _ = h.await;
        }
        let _ = std::fs::remove_file(&self.state.paths.agent_sock);
        let _ = std::fs::remove_file(&self.state.paths.admin_sock);
        let _ = std::fs::remove_file(&self.state.paths.pid_file);
    }
}

/// Starts all 4 daemon listeners (Agent UDS, Agent TCP with HTTP/2+1.1 + `/mcp`,
/// Admin UDS, and Selective CONNECT MITM Proxy) plus live file watchers on `~/.secrets` & `registry.toml`.
pub async fn start_daemon(state: DaemonState) -> anyhow::Result<RunningDaemon> {
    state.paths.ensure_dirs()?;

    let bind_ip: IpAddr = DaemonConfig::load(&state.paths.config_file)
        .ok()
        .and_then(|c| c.bind_addr)
        .and_then(|s| s.parse::<IpAddr>().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let agent_uds = bind_secure_uds(&state.paths.agent_sock)?;
    let admin_uds = bind_secure_uds(&state.paths.admin_sock)?;

    let tcp_listener = TcpListener::bind((bind_ip, state.paths.http_port)).await?;
    let http_addr = tcp_listener.local_addr()?;

    let mitm_listener = TcpListener::bind((bind_ip, state.paths.mitm_port)).await?;
    let mitm_addr = mitm_listener.local_addr()?;

    *state.http_addr.write().expect("http_addr lock") = http_addr.to_string();
    *state.mitm_addr.write().expect("mitm_addr lock") = mitm_addr.to_string();

    let _ = std::fs::write(&state.paths.pid_file, std::process::id().to_string());

    // Live file watchers (non-fatal if filesystem lacks watcher support).
    let state_for_store = state.clone();
    let store_watcher = state
        .store
        .watch(move || {
            state_for_store.sync_store_to_registry();
        })
        .ok();

    let reg_watcher = start_registry_watcher(state.clone()).ok();

    let shutdown = state.shutdown.clone();
    let agent_uds_router = build_agent_router(state.clone(), false);
    let agent_tcp_router = build_agent_router(state.clone(), true);
    let admin_uds_router = build_admin_router(state.clone());

    let mitm_ctx = MitmProxyContext {
        store: state.store.clone(),
        placeholders: state.placeholders.clone(),
        ca: state.ca.clone(),
        audit: state.audit.clone(),
        panic_locked: state.panic_locked.clone(),
        upstream_extra_ca_pem: state.upstream_extra_ca_pem.clone(),
    };

    let h_agent_uds = tokio::spawn(serve_router_uds_h2_auto(
        agent_uds,
        agent_uds_router,
        shutdown.clone(),
    ));
    let h_agent_tcp = tokio::spawn(serve_router_tcp_h2_auto(
        tcp_listener,
        agent_tcp_router,
        shutdown.clone(),
    ));
    let h_admin_uds = tokio::spawn(serve_router_uds_h2_auto(
        admin_uds,
        admin_uds_router,
        shutdown.clone(),
    ));
    let h_mitm = tokio::spawn(async move {
        let _ = serve_mitm_proxy(mitm_listener, mitm_ctx, shutdown).await;
    });

    tracing::info!(
        agent_sock = %state.paths.agent_sock.display(),
        admin_sock = %state.paths.admin_sock.display(),
        http_addr = %http_addr,
        mitm_addr = %mitm_addr,
        "agent-secrets daemon listening"
    );

    Ok(RunningDaemon {
        state,
        http_addr,
        mitm_addr,
        handles: vec![h_agent_uds, h_agent_tcp, h_admin_uds, h_mitm],
        _store_watcher: store_watcher,
        _reg_watcher: reg_watcher,
    })
}

/// Running handle for strictly in-memory `--cloud-sidecar` mode (no `~/.secrets` or watchers).
pub struct RunningSidecar {
    pub state: DaemonState,
    pub http_addr: SocketAddr,
    pub mitm_addr: SocketAddr,
    pub admin_addr: Option<SocketAddr>,
    pub admin_sock: Option<PathBuf>,
    handles: Vec<JoinHandle<()>>,
}

impl RunningSidecar {
    pub fn shutdown(&self) {
        self.state.shutdown.cancel();
    }

    pub async fn wait(self) {
        for h in self.handles {
            let _ = h.await;
        }
        if let Some(ref sock) = self.admin_sock {
            let _ = std::fs::remove_file(sock);
        }
    }
}

/// Starts `asec` in strictly in-memory `--cloud-sidecar` mode for out-of-VM cloud credential
/// brokering. Binds the Agent HTTP/2+1.1 listener, Selective CONNECT MITM listener, and an
/// authenticated Admin control-plane listener (TCP or `0600` UDS) with zero disk state.
pub async fn start_cloud_sidecar(
    state: DaemonState,
    cfg: &SidecarConfig,
) -> anyhow::Result<RunningSidecar> {
    cfg.validate().map_err(|e| anyhow::anyhow!(e))?;

    let tcp_listener = TcpListener::bind((cfg.bind_addr, cfg.http_port)).await?;
    let http_addr = tcp_listener.local_addr()?;

    let mitm_listener = TcpListener::bind((cfg.bind_addr, cfg.mitm_port)).await?;
    let mitm_addr = mitm_listener.local_addr()?;

    *state.http_addr.write().expect("http_addr lock") = http_addr.to_string();
    *state.mitm_addr.write().expect("mitm_addr lock") = mitm_addr.to_string();

    let shutdown = state.shutdown.clone();
    let agent_tcp_router = build_agent_router(state.clone(), true);

    let mitm_ctx = MitmProxyContext {
        store: state.store.clone(),
        placeholders: state.placeholders.clone(),
        ca: state.ca.clone(),
        audit: state.audit.clone(),
        panic_locked: state.panic_locked.clone(),
        upstream_extra_ca_pem: state.upstream_extra_ca_pem.clone(),
    };

    let mut handles = Vec::with_capacity(4);
    handles.push(tokio::spawn(serve_router_tcp_h2_auto(
        tcp_listener,
        agent_tcp_router,
        shutdown.clone(),
    )));
    handles.push(tokio::spawn(async move {
        let _ = serve_mitm_proxy(mitm_listener, mitm_ctx, shutdown.clone()).await;
    }));

    let (admin_addr, admin_sock) = match &cfg.admin_listener {
        AdminListenerConfig::Tcp {
            bind_addr,
            bearer_token,
        } => {
            let listener = TcpListener::bind(bind_addr).await?;
            let bound = listener.local_addr()?;
            let router = build_admin_router_with_bearer_auth(state.clone(), bearer_token.clone());
            handles.push(tokio::spawn(serve_router_tcp_h2_auto(
                listener,
                router,
                state.shutdown.clone(),
            )));
            (Some(bound), None)
        }
        AdminListenerConfig::Uds(path) => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            let listener = bind_secure_uds(path)?;
            let router = build_admin_router(state.clone());
            handles.push(tokio::spawn(serve_router_uds_h2_auto(
                listener,
                router,
                state.shutdown.clone(),
            )));
            (None, Some(path.clone()))
        }
    };

    // Background expired-session reaper so abandoned sessions are zeroized promptly from RAM.
    if cfg.session_reap_interval_secs > 0 {
        let reaper_state = state.clone();
        let reaper_shutdown = state.shutdown.clone();
        let interval = std::time::Duration::from_secs(cfg.session_reap_interval_secs);
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = reaper_shutdown.cancelled() => break,
                    _ = ticker.tick() => {
                        let _ = reaper_state.reap_expired_sessions();
                    }
                }
            }
        }));
    }

    tracing::info!(
        http_addr = %http_addr,
        mitm_addr = %mitm_addr,
        admin_addr = ?admin_addr,
        admin_sock = ?admin_sock,
        allowed_gateway_hosts = ?state.allowed_gateway_hosts,
        "agent-secrets cloud sidecar listening (in-memory only)"
    );

    Ok(RunningSidecar {
        state,
        http_addr,
        mitm_addr,
        admin_addr,
        admin_sock,
        handles,
    })
}

fn start_registry_watcher(state: DaemonState) -> notify::Result<notify::RecommendedWatcher> {
    use notify::{Event, RecursiveMode, Watcher};
    let target = state
        .paths
        .registry_file
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    let parent = state
        .paths
        .registry_file
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        if let Ok(ev) = res {
            let touches = ev
                .paths
                .iter()
                .any(|p| p.file_name().map(|n| n == target).unwrap_or(false));
            if touches {
                let _ = state.reload_registry_from_disk();
            }
        }
    })?;
    watcher.watch(&parent, RecursiveMode::NonRecursive)?;
    Ok(watcher)
}
