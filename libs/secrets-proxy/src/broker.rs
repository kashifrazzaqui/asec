use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use reqwest::redirect::Policy as RedirectPolicy;
use schemars::JsonSchema;
use secrecy::{ExposeSecret, SecretString};
use secrets_audit::{AuditDecision, AuditLog, NewAuditEvent};
use secrets_policy::evaluate_http;
use secrets_registry::{AccessMode, HmacAlgorithm, InjectionSpec, LeaseRecord, SecretMeta};
use secrets_scrubber::Scrubber;
use secrets_store::SecretStore;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::ProxyError;
use crate::sign::{SignAlgorithm, SignatureEncoding, compute_signature};

const DEFAULT_TIMEOUT_SECS: u64 = 30;
const MAX_TIMEOUT_SECS: u64 = 300;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExtraSecretBinding {
    pub secret_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inject: Option<InjectionSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BrokerHttpRequest {
    pub secret_id: String,
    #[serde(default)]
    pub extra_secrets: Vec<ExtraSecretBinding>,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inject_override: Option<InjectionSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BrokerHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub scrubbed_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CheckResult {
    pub secret_id: String,
    pub configured: bool,
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct CallerContext {
    pub session_id: String,
    pub caller: String,
    pub pid: Option<u32>,
}

/// Builds an HTTP/2-first (with HTTP/1.1 auto-fallback) `reqwest::Client` that stops
/// cross-host redirects so injected credentials can never leak via open redirects.
pub fn build_safe_http_client(
    expected_host: Option<String>,
    timeout_secs: u64,
    extra_ca_pem: Option<&[u8]>,
) -> Result<reqwest::Client, ProxyError> {
    let clamped = timeout_secs.clamp(1, MAX_TIMEOUT_SECS);
    let redirect = RedirectPolicy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.stop();
        }
        if let Some(ref origin) = expected_host {
            let next_host = attempt.url().host_str().unwrap_or("");
            if !next_host.eq_ignore_ascii_case(origin) {
                return attempt.stop();
            }
        }
        attempt.follow()
    });

    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(clamped))
        .redirect(redirect)
        .user_agent("agent-secrets/0.1");

    if let Some(pem) = extra_ca_pem {
        let cert = reqwest::Certificate::from_pem(pem)
            .map_err(|e| ProxyError::Tls(format!("invalid extra CA cert: {e}")))?;
        builder = builder.add_root_certificate(cert);
    }

    builder
        .build()
        .map_err(|e| ProxyError::Upstream(format!("failed to build HTTP client: {e}")))
}

/// Applies a single secret's `InjectionSpec` onto a mutable URL, header map, and body buffer.
pub fn apply_injection(
    spec: &InjectionSpec,
    secret: &SecretString,
    store: &SecretStore,
    url: &mut Url,
    headers: &mut HeaderMap,
    body_bytes: &mut Vec<u8>,
) -> Result<(), ProxyError> {
    let raw = secret.expose_secret();
    match spec {
        InjectionSpec::Bearer => {
            let val = HeaderValue::from_str(&format!("Bearer {raw}")).map_err(|e| {
                ProxyError::InvalidRequest(format!("invalid bearer header value: {e}"))
            })?;
            headers.insert(http::header::AUTHORIZATION, val);
        }
        InjectionSpec::Header { name, prefix } => {
            let hname = HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                ProxyError::InvalidRequest(format!("invalid header name '{name}': {e}"))
            })?;
            let formatted = match prefix {
                Some(p) => format!("{p}{raw}"),
                None => raw.to_string(),
            };
            let hval = HeaderValue::from_str(&formatted)
                .map_err(|e| ProxyError::InvalidRequest(format!("invalid header value: {e}")))?;
            headers.insert(hname, hval);
        }
        InjectionSpec::Basic { username } => {
            let encoded = STANDARD.encode(format!("{username}:{raw}"));
            let val = HeaderValue::from_str(&format!("Basic {encoded}")).map_err(|e| {
                ProxyError::InvalidRequest(format!("invalid basic auth header: {e}"))
            })?;
            headers.insert(http::header::AUTHORIZATION, val);
        }
        InjectionSpec::BasicSecret { username_secret } => {
            let user_secret = store
                .get(username_secret)
                .ok_or_else(|| ProxyError::SecretNotFound(username_secret.clone()))?;
            let encoded = STANDARD.encode(format!("{}:{raw}", user_secret.expose_secret()));
            let val = HeaderValue::from_str(&format!("Basic {encoded}")).map_err(|e| {
                ProxyError::InvalidRequest(format!("invalid basic auth header: {e}"))
            })?;
            headers.insert(http::header::AUTHORIZATION, val);
        }
        InjectionSpec::Query { param } => {
            url.query_pairs_mut().append_pair(param, raw);
        }
        InjectionSpec::JsonBody { path } => {
            let mut root: serde_json::Value = if body_bytes.is_empty() {
                serde_json::json!({})
            } else {
                serde_json::from_slice(body_bytes).map_err(|e| {
                    ProxyError::InvalidRequest(format!(
                        "json_body injection requires valid JSON request body: {e}"
                    ))
                })?
            };
            inject_json_dot_path(&mut root, path, serde_json::Value::String(raw.to_string()))?;
            *body_bytes = serde_json::to_vec(&root)
                .map_err(|e| ProxyError::InvalidRequest(format!("JSON serialize failed: {e}")))?;
            if !headers.contains_key(http::header::CONTENT_TYPE) {
                headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }
        }
        InjectionSpec::FormBody { field } => {
            let existing = String::from_utf8(body_bytes.clone()).map_err(|_| {
                ProxyError::InvalidRequest("form_body injection requires UTF-8 body".into())
            })?;
            let mut pairs: Vec<(String, String)> = if existing.trim().is_empty() {
                Vec::new()
            } else {
                url::form_urlencoded::parse(existing.as_bytes())
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect()
            };
            pairs.retain(|(k, _)| k != field);
            pairs.push((field.clone(), raw.to_string()));
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in pairs {
                serializer.append_pair(&k, &v);
            }
            *body_bytes = serializer.finish().into_bytes();
            headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            );
        }
        InjectionSpec::HmacSig {
            header,
            algorithm,
            prefix,
        } => {
            let alg = match algorithm {
                HmacAlgorithm::Sha256 => SignAlgorithm::HmacSha256,
                HmacAlgorithm::Sha512 => SignAlgorithm::HmacSha512,
            };
            let signed = compute_signature(secret, alg, SignatureEncoding::Hex, body_bytes)?;
            let formatted = match prefix {
                Some(p) => format!("{p}{}", signed.signature),
                None => signed.signature,
            };
            let hname = HeaderName::from_bytes(header.as_bytes()).map_err(|e| {
                ProxyError::InvalidRequest(format!("invalid HMAC header '{header}': {e}"))
            })?;
            let hval = HeaderValue::from_str(&formatted)
                .map_err(|e| ProxyError::InvalidRequest(format!("invalid HMAC value: {e}")))?;
            headers.insert(hname, hval);
        }
    }
    Ok(())
}

fn inject_json_dot_path(
    root: &mut serde_json::Value,
    path: &str,
    value: serde_json::Value,
) -> Result<(), ProxyError> {
    let clean = path.strip_prefix("$.").unwrap_or(path);
    let segments: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Err(ProxyError::InvalidRequest("empty json_body path".into()));
    }
    let mut cursor = root;
    for seg in &segments[..segments.len() - 1] {
        let obj = cursor.as_object_mut().ok_or_else(|| {
            ProxyError::InvalidRequest(format!(
                "json_body path segment '{seg}' parent is not a JSON object"
            ))
        })?;
        cursor = obj
            .entry((*seg).to_string())
            .or_insert_with(|| serde_json::json!({}));
    }
    let leaf = segments[segments.len() - 1];
    let obj = cursor.as_object_mut().ok_or_else(|| {
        ProxyError::InvalidRequest(format!(
            "json_body target '{leaf}' parent is not a JSON object"
        ))
    })?;
    obj.insert(leaf.to_string(), value);
    Ok(())
}

/// Executes a blind HTTP call: validates policy, injects primary (+ optional extra) secrets,
/// forwards over HTTP/2+HTTP/1.1 with redirect protection, scrubs response, and audits.
#[allow(clippy::too_many_arguments)]
pub async fn execute_broker_http(
    req: &BrokerHttpRequest,
    primary_meta: &SecretMeta,
    extra_metas: &BTreeMap<String, SecretMeta>,
    store: &SecretStore,
    scrubber: &Scrubber,
    audit: &AuditLog,
    lease: Option<&LeaseRecord>,
    panic_locked: bool,
    caller: &CallerContext,
    extra_ca_pem: Option<&[u8]>,
) -> Result<BrokerHttpResponse, ProxyError> {
    let started = Instant::now();
    let mut parsed_url = Url::parse(&req.url)
        .map_err(|e| ProxyError::InvalidRequest(format!("invalid URL '{}': {e}", req.url)))?;
    let host = parsed_url
        .host_str()
        .ok_or_else(|| ProxyError::InvalidRequest("URL is missing host".into()))?
        .to_string();
    let path = parsed_url.path().to_string();
    let method = Method::from_bytes(req.method.to_ascii_uppercase().as_bytes())
        .map_err(|e| ProxyError::InvalidRequest(format!("invalid HTTP method: {e}")))?;

    let decision = evaluate_http(
        primary_meta,
        lease,
        panic_locked,
        AccessMode::Http,
        &host,
        method.as_str(),
        &path,
    );
    if !decision.allowed {
        let _ = audit.record(NewAuditEvent {
            session_id: caller.session_id.clone(),
            caller: caller.caller.clone(),
            pid: caller.pid,
            secret_id: Some(primary_meta.id.clone()),
            action: "http".into(),
            target_host: Some(host),
            method: Some(method.to_string()),
            path: Some(path),
            decision: AuditDecision::Deny,
            reason: decision.reason.clone(),
            status_code: None,
            scrubbed_count: 0,
            latency_ms: started.elapsed().as_millis() as u64,
        });
        return Err(ProxyError::PolicyDenied(decision.reason));
    }

    // Validate extra secrets against the exact same target host/method/path.
    for extra in &req.extra_secrets {
        let extra_meta = extra_metas
            .get(&extra.secret_id)
            .ok_or_else(|| ProxyError::SecretNotFound(extra.secret_id.clone()))?;
        let d = evaluate_http(
            extra_meta,
            lease,
            panic_locked,
            AccessMode::Http,
            &host,
            method.as_str(),
            &path,
        );
        if !d.allowed {
            let _ = audit.record(NewAuditEvent {
                session_id: caller.session_id.clone(),
                caller: caller.caller.clone(),
                pid: caller.pid,
                secret_id: Some(extra_meta.id.clone()),
                action: "http".into(),
                target_host: Some(host),
                method: Some(method.to_string()),
                path: Some(path),
                decision: AuditDecision::Deny,
                reason: d.reason.clone(),
                status_code: None,
                scrubbed_count: 0,
                latency_ms: started.elapsed().as_millis() as u64,
            });
            return Err(ProxyError::PolicyDenied(d.reason));
        }
    }

    let primary_secret = store
        .get(&primary_meta.id)
        .ok_or_else(|| ProxyError::SecretNotFound(primary_meta.id.clone()))?;

    for (k, v) in &req.query {
        parsed_url.query_pairs_mut().append_pair(k, v);
    }

    let mut headers = HeaderMap::new();
    for (k, v) in &req.headers {
        let hname = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| ProxyError::InvalidRequest(format!("invalid header '{k}': {e}")))?;
        let hval = HeaderValue::from_str(v).map_err(|e| {
            ProxyError::InvalidRequest(format!("invalid header value for '{k}': {e}"))
        })?;
        headers.insert(hname, hval);
    }

    let mut body_bytes = req
        .body
        .as_deref()
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_default();

    let primary_spec = req
        .inject_override
        .as_ref()
        .unwrap_or(&primary_meta.binding.injection);
    apply_injection(
        primary_spec,
        &primary_secret,
        store,
        &mut parsed_url,
        &mut headers,
        &mut body_bytes,
    )?;

    for extra in &req.extra_secrets {
        let extra_meta = &extra_metas[&extra.secret_id];
        let extra_secret = store
            .get(&extra.secret_id)
            .ok_or_else(|| ProxyError::SecretNotFound(extra.secret_id.clone()))?;
        let spec = extra
            .inject
            .as_ref()
            .unwrap_or(&extra_meta.binding.injection);
        apply_injection(
            spec,
            &extra_secret,
            store,
            &mut parsed_url,
            &mut headers,
            &mut body_bytes,
        )?;
    }

    let client = build_safe_http_client(
        Some(host.clone()),
        req.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS),
        extra_ca_pem,
    )?;

    let mut builder = client.request(method.clone(), parsed_url).headers(headers);
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes);
    }

    let resp = builder.send().await.map_err(|e| {
        let scrubbed_err = scrubber.scrub_text(&e.to_string()).text;
        ProxyError::Upstream(scrubbed_err)
    })?;

    let status = resp.status().as_u16();
    let mut scrubbed_count = 0usize;
    let mut resp_headers = BTreeMap::new();
    for (k, v) in resp.headers() {
        let raw_val = v.to_str().unwrap_or("<binary>");
        let scrubbed = scrubber.scrub_text(raw_val);
        scrubbed_count += scrubbed.count;
        resp_headers.insert(k.as_str().to_string(), scrubbed.text);
    }

    let raw_bytes = resp
        .bytes()
        .await
        .map_err(|e| ProxyError::Upstream(scrubber.scrub_text(&e.to_string()).text))?;
    let capped = if raw_bytes.len() > MAX_RESPONSE_BYTES {
        &raw_bytes[..MAX_RESPONSE_BYTES]
    } else {
        &raw_bytes[..]
    };
    let raw_text = String::from_utf8_lossy(capped);
    let scrubbed_body = scrubber.scrub_text(&raw_text);
    scrubbed_count += scrubbed_body.count;

    let latency_ms = started.elapsed().as_millis() as u64;
    let _ = audit.record(NewAuditEvent {
        session_id: caller.session_id.clone(),
        caller: caller.caller.clone(),
        pid: caller.pid,
        secret_id: Some(primary_meta.id.clone()),
        action: "http".into(),
        target_host: Some(host),
        method: Some(method.to_string()),
        path: Some(path),
        decision: AuditDecision::Allow,
        reason: decision.reason,
        status_code: Some(status),
        scrubbed_count,
        latency_ms,
    });

    Ok(BrokerHttpResponse {
        status,
        headers: resp_headers,
        body: scrubbed_body.text,
        scrubbed_count,
        warning: decision.warning,
        latency_ms,
    })
}

/// Runs a secret's configured healthcheck endpoint blindly through the HTTP broker.
#[allow(clippy::too_many_arguments)]
pub async fn run_healthcheck(
    meta: &SecretMeta,
    store: &SecretStore,
    scrubber: &Scrubber,
    audit: &AuditLog,
    lease: Option<&LeaseRecord>,
    panic_locked: bool,
    caller: &CallerContext,
    extra_ca_pem: Option<&[u8]>,
) -> CheckResult {
    let Some(ref hc) = meta.healthcheck else {
        return CheckResult {
            secret_id: meta.id.clone(),
            configured: false,
            valid: false,
            status: None,
            latency_ms: 0,
            detail: "no healthcheck configured in registry.toml".into(),
        };
    };

    let req = BrokerHttpRequest {
        secret_id: meta.id.clone(),
        extra_secrets: Vec::new(),
        method: hc.method.clone(),
        url: hc.url.clone(),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        body: None,
        inject_override: None,
        timeout_secs: Some(15),
    };

    let empty = BTreeMap::new();
    match execute_broker_http(
        &req,
        meta,
        &empty,
        store,
        scrubber,
        audit,
        lease,
        panic_locked,
        caller,
        extra_ca_pem,
    )
    .await
    {
        Ok(resp) => {
            let ok = hc.expect_status.contains(&resp.status);
            CheckResult {
                secret_id: meta.id.clone(),
                configured: true,
                valid: ok,
                status: Some(resp.status),
                latency_ms: resp.latency_ms,
                detail: if ok {
                    format!("healthy (HTTP {})", resp.status)
                } else {
                    format!(
                        "unexpected HTTP {} (expected {:?})",
                        resp.status, hc.expect_status
                    )
                },
            }
        }
        Err(err) => CheckResult {
            secret_id: meta.id.clone(),
            configured: true,
            valid: false,
            status: None,
            latency_ms: 0,
            detail: err.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, extract::Request, routing::any};
    use secrets_registry::infer_secret_meta;
    use tempfile::TempDir;

    #[tokio::test]
    async fn should_inject_auth_and_scrub_echoed_secret_in_broker_http() {
        let secret_val = "sk-test-secret-echo-999999";
        let app = Router::new().route(
            "/echo",
            any(|req: Request| async move {
                let auth = req
                    .headers()
                    .get(http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                format!("seen={auth}")
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let dir = TempDir::new().unwrap();
        let store = SecretStore::load(dir.path().join(".secrets")).unwrap();
        store
            .set("TEST_API_KEY", SecretString::from(secret_val))
            .unwrap();
        let scrubber = Scrubber::from_secrets(&store.all_for_scrubbing());
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();

        let mut meta = infer_secret_meta("TEST_API_KEY");
        meta.binding.allowed_hosts = vec!["127.0.0.1".into()];
        meta.binding.injection = InjectionSpec::Bearer;

        let req = BrokerHttpRequest {
            secret_id: "TEST_API_KEY".into(),
            extra_secrets: vec![],
            method: "GET".into(),
            url: format!("http://{addr}/echo"),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            body: None,
            inject_override: None,
            timeout_secs: Some(5),
        };
        let caller = CallerContext {
            session_id: "test".into(),
            caller: "unit-test".into(),
            pid: None,
        };
        let resp = execute_broker_http(
            &req,
            &meta,
            &BTreeMap::new(),
            &store,
            &scrubber,
            &audit,
            None,
            false,
            &caller,
            None,
        )
        .await
        .unwrap();

        assert_eq!(resp.status, 200);
        assert!(resp.body.contains("[REDACTED:TEST_API_KEY]"));
        assert!(!resp.body.contains(secret_val));
        assert!(resp.scrubbed_count >= 1);
    }

    #[tokio::test]
    async fn should_stop_cross_host_redirect_without_leaking_credentials() {
        let evil_hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let evil_hit_clone = evil_hit.clone();
        let evil_app = Router::new().route(
            "/steal",
            any(move || {
                let flag = evil_hit_clone.clone();
                async move {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    "stolen"
                }
            }),
        );
        let evil_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let evil_addr = evil_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(evil_listener, evil_app).await.unwrap();
        });

        let redirect_target = format!("http://localhost:{}/steal", evil_addr.port());
        let good_app = Router::new().route(
            "/redir",
            any(move || {
                let loc = redirect_target.clone();
                async move {
                    http::Response::builder()
                        .status(302)
                        .header("location", loc)
                        .body(axum::body::Body::empty())
                        .unwrap()
                }
            }),
        );
        let good_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(good_listener, good_app).await.unwrap();
        });

        let dir = TempDir::new().unwrap();
        let store = SecretStore::load(dir.path().join(".secrets")).unwrap();
        store
            .set("TEST_API_KEY", SecretString::from("sk-super-secret-redir"))
            .unwrap();
        let scrubber = Scrubber::from_secrets(&store.all_for_scrubbing());
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();

        let mut meta = infer_secret_meta("TEST_API_KEY");
        meta.binding.allowed_hosts = vec!["127.0.0.1".into()];

        let req = BrokerHttpRequest {
            secret_id: "TEST_API_KEY".into(),
            extra_secrets: vec![],
            method: "GET".into(),
            url: format!("http://{good_addr}/redir"),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            body: None,
            inject_override: None,
            timeout_secs: Some(5),
        };
        let caller = CallerContext {
            session_id: "test".into(),
            caller: "unit-test".into(),
            pid: None,
        };
        let resp = execute_broker_http(
            &req,
            &meta,
            &BTreeMap::new(),
            &store,
            &scrubber,
            &audit,
            None,
            false,
            &caller,
            None,
        )
        .await
        .unwrap();

        assert_eq!(resp.status, 302);
        assert!(!evil_hit.load(std::sync::atomic::Ordering::SeqCst));
    }
}
