use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto as hyper_auto;
use rand::RngCore;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use secrecy::{ExposeSecret, SecretString};
use secrets_audit::{AuditDecision, AuditLog, NewAuditEvent};
use secrets_policy::{host_matches_allowlist, strip_port};
use secrets_scrubber::Scrubber;
use secrets_store::SecretStore;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::ProxyError;
use crate::broker::build_safe_http_client;

#[derive(Debug, Clone)]
pub struct PlaceholderEntry {
    pub token: String,
    pub secret_id: String,
    pub allowed_hosts: Vec<String>,
    pub caller: String,
    pub session_id: String,
    pub expires_at: DateTime<Utc>,
}

/// Thread-safe registry of session-bound opaque placeholder tokens (`as_ph_...`).
#[derive(Clone, Default)]
pub struct PlaceholderTable {
    entries: Arc<RwLock<HashMap<String, PlaceholderEntry>>>,
}

impl PlaceholderTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mint(
        &self,
        secret_id: impl Into<String>,
        allowed_hosts: Vec<String>,
        session_id: impl Into<String>,
        caller: impl Into<String>,
        ttl: Duration,
    ) -> String {
        let mut raw = [0u8; 16];
        rand::rng().fill_bytes(&mut raw);
        let token = format!("as_ph_{}", hex::encode(raw));
        let entry = PlaceholderEntry {
            token: token.clone(),
            secret_id: secret_id.into(),
            allowed_hosts,
            caller: caller.into(),
            session_id: session_id.into(),
            expires_at: Utc::now() + ttl,
        };
        let mut guard = self
            .entries
            .write()
            .expect("placeholder write lock poisoned");
        guard.insert(token.clone(), entry);
        token
    }

    pub fn revoke_all(&self) {
        let mut guard = self
            .entries
            .write()
            .expect("placeholder write lock poisoned");
        guard.clear();
    }

    pub fn lookup(&self, token: &str) -> Option<PlaceholderEntry> {
        let now = Utc::now();
        let mut guard = self
            .entries
            .write()
            .expect("placeholder write lock poisoned");
        guard.retain(|_, e| e.expires_at > now);
        guard.get(token).cloned()
    }

    pub fn revoke_by_session(&self, session_id: &str) {
        let mut guard = self
            .entries
            .write()
            .expect("placeholder write lock poisoned");
        guard.retain(|_, e| e.session_id != session_id);
    }

    /// Updates expiration time for all active placeholders bound to `session_id`
    /// without changing their opaque token values.
    pub fn extend_session_expiry(&self, session_id: &str, new_expires_at: DateTime<Utc>) -> usize {
        let mut guard = self
            .entries
            .write()
            .expect("placeholder write lock poisoned");
        let mut updated = 0usize;
        for entry in guard.values_mut() {
            if entry.session_id == session_id {
                entry.expires_at = new_expires_at;
                updated += 1;
            }
        }
        updated
    }

    pub fn revoke_by_secret(&self, secret_id: &str) {
        let mut guard = self
            .entries
            .write()
            .expect("placeholder write lock poisoned");
        guard.retain(|_, e| e.secret_id != secret_id);
    }

    pub fn active_entries(&self) -> Vec<PlaceholderEntry> {
        let now = Utc::now();
        let mut guard = self
            .entries
            .write()
            .expect("placeholder write lock poisoned");
        guard.retain(|_, e| e.expires_at > now);
        guard.values().cloned().collect()
    }

    pub fn active_mitm_hosts(&self) -> Vec<String> {
        let entries = self.active_entries();
        let mut hosts = Vec::new();
        for entry in entries {
            for h in entry.allowed_hosts {
                if !hosts.contains(&h) {
                    hosts.push(h);
                }
            }
        }
        hosts
    }
}

/// Local Certificate Authority used strictly for selective MITM on allowlisted hosts.
/// Supports both persistent on-disk CA storage and strictly in-RAM ephemeral CAs.
pub struct LocalCa {
    ca_cert_pem: String,
    ca_key_pem: SecretString,
    ca_bundle_pem: String,
    ca_bundle_path: PathBuf,
    in_memory: bool,
    leaf_cache: RwLock<HashMap<String, Arc<rustls::ServerConfig>>>,
}

fn generate_self_signed_ca() -> Result<(String, SecretString), ProxyError> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params
        .distinguished_name
        .push(DnType::CommonName, "agent-secrets Local Proxy CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "agent-secrets");
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let key_pair = KeyPair::generate()
        .map_err(|e| ProxyError::Tls(format!("CA keypair generation failed: {e}")))?;
    let key_pem = SecretString::from(key_pair.serialize_pem());
    let certified = CertifiedIssuer::self_signed(params, key_pair)
        .map_err(|e| ProxyError::Tls(format!("CA self-sign failed: {e}")))?;
    let cert_pem = certified.pem();
    Ok((cert_pem, key_pem))
}

fn build_combined_ca_bundle(ca_cert_pem: &str, exclude_path: Option<&Path>) -> String {
    let mut combined = String::new();
    let mut candidate_bundles: Vec<PathBuf> = Vec::new();
    if let Some(env_ca) = std::env::var_os("SSL_CERT_FILE").map(PathBuf::from)
        && exclude_path != Some(env_ca.as_path())
    {
        candidate_bundles.push(env_ca);
    }
    for sys_bundle in [
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/certs/ca-bundle.crt",
    ] {
        candidate_bundles.push(PathBuf::from(sys_bundle));
    }
    for sys_bundle in candidate_bundles {
        if let Ok(sys_pem) = fs::read_to_string(&sys_bundle) {
            combined.push_str(&sys_pem);
            if !combined.ends_with('\n') {
                combined.push('\n');
            }
            break;
        }
    }
    combined.push_str(ca_cert_pem);
    combined
}

impl LocalCa {
    pub fn load_or_create(ca_dir: &Path) -> Result<Self, ProxyError> {
        fs::create_dir_all(ca_dir)?;
        let cert_path = ca_dir.join("ca.pem");
        let key_path = ca_dir.join("ca.key");
        let bundle_path = ca_dir.join("ca-bundle.pem");

        let (ca_cert_pem, ca_key_pem) = if cert_path.exists() && key_path.exists() {
            (
                fs::read_to_string(&cert_path)?,
                SecretString::from(fs::read_to_string(&key_path)?),
            )
        } else {
            let (cert_pem, key_pem) = generate_self_signed_ca()?;
            write_secure_file(&cert_path, cert_pem.as_bytes(), 0o644)?;
            write_secure_file(&key_path, key_pem.expose_secret().as_bytes(), 0o600)?;
            (cert_pem, key_pem)
        };

        // Build combined CA bundle (system public roots + our local CA) so clients using
        // SSL_CERT_FILE / REQUESTS_CA_BUNDLE trust both passthrough public sites and MITM hosts.
        let ca_bundle_pem = build_combined_ca_bundle(&ca_cert_pem, Some(&bundle_path));
        write_secure_file(&bundle_path, ca_bundle_pem.as_bytes(), 0o644)?;

        Ok(Self {
            ca_cert_pem,
            ca_key_pem,
            ca_bundle_pem,
            ca_bundle_path: bundle_path,
            in_memory: false,
            leaf_cache: RwLock::new(HashMap::new()),
        })
    }

    /// Generates an ephemeral self-signed Certificate Authority strictly in RAM (zero disk writes).
    /// Private key material is zeroized on drop.
    pub fn in_memory() -> Result<Self, ProxyError> {
        let (ca_cert_pem, ca_key_pem) = generate_self_signed_ca()?;
        let ca_bundle_pem = build_combined_ca_bundle(&ca_cert_pem, None);
        Ok(Self {
            ca_cert_pem,
            ca_key_pem,
            ca_bundle_pem,
            ca_bundle_path: PathBuf::new(),
            in_memory: true,
            leaf_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn is_in_memory(&self) -> bool {
        self.in_memory
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn ca_bundle_pem(&self) -> &str {
        &self.ca_bundle_pem
    }

    pub fn ca_bundle_path(&self) -> &Path {
        &self.ca_bundle_path
    }

    pub fn server_config_for_host(
        &self,
        host: &str,
    ) -> Result<Arc<rustls::ServerConfig>, ProxyError> {
        let clean = strip_port(host).to_ascii_lowercase();
        if let Some(cached) = self
            .leaf_cache
            .read()
            .expect("leaf_cache read lock poisoned")
            .get(&clean)
        {
            return Ok(cached.clone());
        }

        let ca_key = KeyPair::from_pem(self.ca_key_pem.expose_secret())
            .map_err(|e| ProxyError::Tls(format!("failed to parse CA key: {e}")))?;
        let issuer = Issuer::from_ca_cert_pem(&self.ca_cert_pem, ca_key)
            .map_err(|e| ProxyError::Tls(format!("failed to parse CA cert: {e}")))?;

        let mut leaf_params = CertificateParams::new(vec![clean.clone()])
            .map_err(|e| ProxyError::Tls(format!("invalid leaf SAN '{clean}': {e}")))?;
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, clean.clone());
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let leaf_key = KeyPair::generate()
            .map_err(|e| ProxyError::Tls(format!("leaf key generation failed: {e}")))?;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .map_err(|e| ProxyError::Tls(format!("leaf signing failed: {e}")))?;

        let leaf_cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let ca_cert_der = CertificateDer::from_pem_slice(self.ca_cert_pem.as_bytes())
            .map_err(|e| ProxyError::Tls(format!("failed to decode CA DER: {e}")))?;
        let leaf_key_der = PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes())
            .map_err(|e| ProxyError::Tls(format!("failed to decode leaf key DER: {e}")))?;

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ProxyError::Tls(format!("TLS protocol version config error: {e}")))?
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert_der, ca_cert_der], leaf_key_der)
            .map_err(|e| ProxyError::Tls(format!("TLS leaf cert config error: {e}")))?;

        // Advertise HTTP/2 first with HTTP/1.1 fallback inside the MITM tunnel.
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let arc = Arc::new(config);

        self.leaf_cache
            .write()
            .expect("leaf_cache write lock poisoned")
            .insert(clean, arc.clone());
        Ok(arc)
    }
}

#[derive(Clone)]
pub struct MitmProxyContext {
    pub store: SecretStore,
    pub placeholders: PlaceholderTable,
    pub ca: Arc<LocalCa>,
    pub audit: AuditLog,
    pub panic_locked: Arc<std::sync::atomic::AtomicBool>,
    /// Optional extra root CA PEM trusted on the upstream leg (useful for offline TLS tests).
    pub upstream_extra_ca_pem: Option<Vec<u8>>,
}

/// Runs the Selective CONNECT MITM Proxy on `listener` until `shutdown` is cancelled.
pub async fn serve_mitm_proxy(
    listener: TcpListener,
    ctx: MitmProxyContext,
    shutdown: CancellationToken,
) -> Result<(), ProxyError> {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                break;
            }
            accept_res = listener.accept() => {
                let (stream, _peer) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "MITM proxy accept error");
                        continue;
                    }
                };
                let ctx_clone = ctx.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: Request<Incoming>| {
                        let c = ctx_clone.clone();
                        async move { handle_proxy_request(req, c).await }
                    });
                    if let Err(err) = hyper::server::conn::http1::Builder::new()
                        .preserve_header_case(true)
                        .title_case_headers(true)
                        .serve_connection(io, service)
                        .with_upgrades()
                        .await
                    {
                        tracing::debug!(error = %err, "MITM outer HTTP/1 connection ended");
                    }
                });
            }
        }
    }
    Ok(())
}

async fn handle_proxy_request(
    req: Request<Incoming>,
    ctx: MitmProxyContext,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if req.method() == Method::CONNECT {
        let Some(authority) = req.uri().authority().map(|a| a.to_string()) else {
            return Ok(simple_response(
                StatusCode::BAD_REQUEST,
                "CONNECT requires host:port authority",
            ));
        };
        let host = strip_port(&authority).to_string();
        let active_hosts = ctx.placeholders.active_mitm_hosts();
        let should_mitm = host_matches_allowlist(&host, &active_hosts);

        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    if should_mitm {
                        if let Err(err) = handle_mitm_tunnel(upgraded, authority, host, ctx).await {
                            tracing::debug!(error = %err, "MITM tunnel closed");
                        }
                    } else if let Err(err) = handle_passthrough_tunnel(upgraded, &authority).await {
                        tracing::debug!(error = %err, "passthrough tunnel closed");
                    }
                }
                Err(err) => tracing::debug!(error = %err, "CONNECT upgrade error"),
            }
        });

        return Ok(Response::new(Full::new(Bytes::new())));
    }

    // Plain HTTP forward proxy request (`GET http://host:port/path`).
    let uri = req.uri().clone();
    let scheme = uri.scheme_str().unwrap_or("http").to_string();
    let authority = uri.authority().map(|a| a.as_str().to_string()).or_else(|| {
        req.headers()
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
    });
    let Some(authority) = authority else {
        return Ok(simple_response(
            StatusCode::BAD_REQUEST,
            "missing target host",
        ));
    };
    let resp = forward_inspected_request(req, &scheme, &authority, &ctx).await;
    Ok(resp)
}

async fn handle_passthrough_tunnel(
    upgraded: hyper::upgrade::Upgraded,
    authority: &str,
) -> Result<(), ProxyError> {
    let mut upstream = TcpStream::connect(authority).await?;
    let mut client = TokioIo::new(upgraded);
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn handle_mitm_tunnel(
    upgraded: hyper::upgrade::Upgraded,
    authority: String,
    host: String,
    ctx: MitmProxyContext,
) -> Result<(), ProxyError> {
    let server_cfg = ctx.ca.server_config_for_host(&host)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let tls_stream = acceptor
        .accept(TokioIo::new(upgraded))
        .await
        .map_err(|e| ProxyError::Tls(format!("TLS accept failed for '{host}': {e}")))?;

    let io = TokioIo::new(tls_stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let auth = authority.clone();
        let c = ctx.clone();
        async move {
            let resp = forward_inspected_request(req, "https", &auth, &c).await;
            Ok::<_, std::convert::Infallible>(resp)
        }
    });

    // Supports both HTTP/2 and HTTP/1.1 inside the intercepted TLS tunnel.
    let _ = hyper_auto::Builder::new(TokioExecutor::new())
        .serve_connection(io, service)
        .await;
    Ok(())
}

async fn forward_inspected_request(
    req: Request<Incoming>,
    scheme: &str,
    authority: &str,
    ctx: &MitmProxyContext,
) -> Response<Full<Bytes>> {
    let started = Instant::now();
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let host = strip_port(authority).to_string();

    let mut headers = req.headers().clone();
    let body_bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes().to_vec(),
        Err(err) => {
            return simple_response(
                StatusCode::BAD_REQUEST,
                &format!("failed reading request body: {err}"),
            );
        }
    };

    let mut url_str = format!("{scheme}://{authority}{path_and_query}");
    let mut out_body = body_bytes;
    let active = ctx.placeholders.active_entries();
    let panic_locked = ctx.panic_locked.load(std::sync::atomic::Ordering::SeqCst);

    let mut swapped_secrets: Vec<(String, String, String)> = Vec::new();

    for entry in &active {
        let in_url = url_str.contains(&entry.token);
        let in_headers = headers.values().any(|v| {
            v.to_str()
                .map(|s| s.contains(&entry.token))
                .unwrap_or(false)
        });
        let in_body = std::str::from_utf8(&out_body)
            .map(|s| s.contains(&entry.token))
            .unwrap_or(false);

        if !(in_url || in_headers || in_body) {
            continue;
        }

        if panic_locked {
            let _ = ctx.audit.record(NewAuditEvent {
                session_id: entry.session_id.clone(),
                caller: entry.caller.clone(),
                pid: None,
                secret_id: Some(entry.secret_id.clone()),
                action: "mitm_proxy".into(),
                target_host: Some(host.clone()),
                method: Some(method.to_string()),
                path: Some(path_and_query.clone()),
                decision: AuditDecision::Deny,
                reason: "daemon is locked by panic killswitch".into(),
                status_code: Some(403),
                scrubbed_count: 0,
                latency_ms: started.elapsed().as_millis() as u64,
            });
            return simple_response(
                StatusCode::FORBIDDEN,
                "blocked: daemon is locked by panic killswitch",
            );
        }

        if !host_matches_allowlist(&host, &entry.allowed_hosts) {
            let reason = format!(
                "blocked: placeholder for '{}' is not allowed on host '{}' (allowed: {})",
                entry.secret_id,
                host,
                entry.allowed_hosts.join(", ")
            );
            let _ = ctx.audit.record(NewAuditEvent {
                session_id: entry.session_id.clone(),
                caller: entry.caller.clone(),
                pid: None,
                secret_id: Some(entry.secret_id.clone()),
                action: "mitm_proxy".into(),
                target_host: Some(host.clone()),
                method: Some(method.to_string()),
                path: Some(path_and_query.clone()),
                decision: AuditDecision::Deny,
                reason: reason.clone(),
                status_code: Some(403),
                scrubbed_count: 0,
                latency_ms: started.elapsed().as_millis() as u64,
            });
            return simple_response(StatusCode::FORBIDDEN, &reason);
        }

        let Some(real_secret) = ctx.store.get(&entry.secret_id) else {
            return simple_response(
                StatusCode::BAD_GATEWAY,
                &format!("secret '{}' missing from store", entry.secret_id),
            );
        };
        let real_val = real_secret.expose_secret();

        if in_url {
            url_str = url_str.replace(&entry.token, real_val);
        }
        if in_headers {
            let mut updated = HeaderMap::new();
            for (k, v) in &headers {
                if let Ok(s) = v.to_str()
                    && s.contains(&entry.token)
                {
                    let replaced = s.replace(&entry.token, real_val);
                    if let Ok(hv) = HeaderValue::from_str(&replaced) {
                        updated.insert(k.clone(), hv);
                        continue;
                    }
                }
                updated.insert(k.clone(), v.clone());
            }
            headers = updated;
        }
        if in_body && let Ok(s) = std::str::from_utf8(&out_body) {
            out_body = s.replace(&entry.token, real_val).into_bytes();
        }
        swapped_secrets.push((
            entry.secret_id.clone(),
            entry.session_id.clone(),
            entry.caller.clone(),
        ));
    }

    // Strip hop-by-hop headers before forwarding upstream.
    let mut forward_headers = HeaderMap::new();
    for (k, v) in &headers {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "proxy-connection"
                | "keep-alive"
                | "transfer-encoding"
                | "content-length"
        ) {
            continue;
        }
        forward_headers.insert(k.clone(), v.clone());
    }

    let client = match build_safe_http_client(
        Some(host.clone()),
        60,
        ctx.upstream_extra_ca_pem.as_deref(),
    ) {
        Ok(c) => c,
        Err(err) => return simple_response(StatusCode::BAD_GATEWAY, &err.to_string()),
    };

    let mut req_builder = client
        .request(method.clone(), &url_str)
        .headers(forward_headers);
    if !out_body.is_empty() {
        req_builder = req_builder.body(out_body);
    }

    let scrubber = Scrubber::from_secrets(&ctx.store.all_for_scrubbing());
    let upstream_resp = match req_builder.send().await {
        Ok(r) => r,
        Err(err) => {
            let clean_err = scrubber.scrub_text(&err.to_string()).text;
            return simple_response(StatusCode::BAD_GATEWAY, &clean_err);
        }
    };

    let status = upstream_resp.status();
    let mut resp_builder = Response::builder().status(status);
    let mut scrubbed_count = 0usize;
    for (k, v) in upstream_resp.headers() {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection" | "keep-alive" | "transfer-encoding" | "content-length"
        ) {
            continue;
        }
        if let Ok(s) = v.to_str() {
            let scrubbed = scrubber.scrub_text(s);
            scrubbed_count += scrubbed.count;
            if let Ok(hv) = HeaderValue::from_str(&scrubbed.text)
                && let Ok(hn) = HeaderName::from_bytes(k.as_str().as_bytes())
            {
                resp_builder = resp_builder.header(hn, hv);
            }
        }
    }

    let raw_resp_bytes = upstream_resp.bytes().await.unwrap_or_default();
    let (clean_bytes, body_scrubs) = scrubber.scrub_bytes(&raw_resp_bytes);
    scrubbed_count += body_scrubs;

    let latency_ms = started.elapsed().as_millis() as u64;
    for (secret_id, session_id, caller) in swapped_secrets {
        let _ = ctx.audit.record(NewAuditEvent {
            session_id,
            caller,
            pid: None,
            secret_id: Some(secret_id),
            action: "mitm_proxy".into(),
            target_host: Some(host.clone()),
            method: Some(method.to_string()),
            path: Some(path_and_query.clone()),
            decision: AuditDecision::Allow,
            reason: format!("swapped placeholder on allowlisted host '{host}'"),
            status_code: Some(status.as_u16()),
            scrubbed_count,
            latency_ms,
        });
    }

    resp_builder
        .body(Full::new(Bytes::from(clean_bytes)))
        .unwrap_or_else(|_| {
            simple_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error")
        })
}

fn simple_response(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(msg.to_string())))
        .unwrap()
}

#[cfg(unix)]
fn write_secure_file(path: &Path, data: &[u8], mode: u32) -> Result<(), ProxyError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secure_file(path: &Path, data: &[u8], _mode: u32) -> Result<(), ProxyError> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;
    use tempfile::TempDir;

    #[tokio::test]
    async fn should_swap_placeholder_over_https_mitm_and_block_disallowed_host() {
        let dir = TempDir::new().unwrap();
        let store = SecretStore::load(dir.path().join(".secrets")).unwrap();
        let real_secret = "sk-mitm-real-value-424242";
        store
            .set("OPENAI_API_KEY", SecretString::from(real_secret))
            .unwrap();

        let local_ca = Arc::new(LocalCa::load_or_create(&dir.path().join("ca")).unwrap());

        // Start a local HTTPS upstream server signed by a test CA.
        let upstream_ca = LocalCa::load_or_create(&dir.path().join("upstream-ca")).unwrap();
        let upstream_tls_cfg = upstream_ca.server_config_for_host("127.0.0.1").unwrap();
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();

        let upstream_acceptor = TlsAcceptor::from(upstream_tls_cfg);
        tokio::spawn(async move {
            while let Ok((stream, _)) = upstream_listener.accept().await {
                let acc = upstream_acceptor.clone();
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
                            let ok = auth == "Bearer sk-mitm-real-value-424242";
                            let body = format!("auth_ok={ok} echo={auth}");
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                Bytes::from(body),
                            )))
                        });
                        let _ = hyper_auto::Builder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    }
                });
            }
        });

        let placeholders = PlaceholderTable::new();
        let token = placeholders.mint(
            "OPENAI_API_KEY",
            vec!["127.0.0.1".into()],
            "sess-1",
            "test-agent",
            Duration::minutes(5),
        );

        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let shutdown = CancellationToken::new();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let ctx = MitmProxyContext {
            store: store.clone(),
            placeholders: placeholders.clone(),
            ca: local_ca.clone(),
            audit: audit.clone(),
            panic_locked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            upstream_extra_ca_pem: Some(upstream_ca.ca_cert_pem().as_bytes().to_vec()),
        };

        let proxy_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let _ = serve_mitm_proxy(proxy_listener, ctx, proxy_shutdown).await;
        });

        let proxy_ca_cert =
            reqwest::Certificate::from_pem(local_ca.ca_cert_pem().as_bytes()).unwrap();
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://{proxy_addr}")).unwrap())
            .add_root_certificate(proxy_ca_cert)
            .build()
            .unwrap();

        // 1. Allowed host: placeholder is swapped to real secret on wire, and echoed secret is scrubbed!
        let resp = client
            .get(format!("https://{upstream_addr}/v1/test"))
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let text = resp.text().await.unwrap();
        assert!(text.contains("auth_ok=true"), "got body: {text}");
        assert!(!text.contains(real_secret));
        assert!(text.contains("[REDACTED:OPENAI_API_KEY]"));

        // 2. Disallowed host over plain HTTP forward request: blocked with 403 and audited!
        let blocked = client
            .get(format!("http://localhost:{}/steal", upstream_addr.port()))
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status().as_u16(), 403);

        shutdown.cancel();
    }

    #[test]
    fn should_generate_ephemeral_ca_and_leaf_config_purely_in_memory() {
        let ca = LocalCa::in_memory().unwrap();
        assert!(ca.is_in_memory());
        assert!(ca.ca_bundle_path().as_os_str().is_empty());
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));
        assert!(ca.ca_bundle_pem().contains(ca.ca_cert_pem()));

        let cfg1 = ca.server_config_for_host("api.openai.com:443").unwrap();
        let cfg2 = ca.server_config_for_host("API.OPENAI.COM").unwrap();
        assert!(Arc::ptr_eq(&cfg1, &cfg2));
    }
}
