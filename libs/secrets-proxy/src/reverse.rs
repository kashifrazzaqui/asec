use std::time::Instant;

use bytes::Bytes;
use futures::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use secrets_audit::{AuditDecision, AuditLog, NewAuditEvent};
use secrets_policy::evaluate_http;
use secrets_registry::{AccessMode, InjectionSpec, LeaseRecord, SecretMeta};
use secrets_scrubber::Scrubber;
use secrets_store::SecretStore;
use url::Url;

use crate::ProxyError;
use crate::broker::{CallerContext, apply_injection, build_safe_http_client};

/// Headers stripped before forwarding upstream on reverse-proxy requests.
const STRIP_REQUEST_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    // Strip broker session auth / dummy SDK auth before injecting real credential.
    "authorization",
    "x-agent-secrets-token",
];

const STRIP_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
];

pub struct ReverseProxyOutcome {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body_stream: futures::stream::BoxStream<'static, Result<Bytes, std::io::Error>>,
    pub warning: Option<String>,
}

/// Forwards a reverse-proxy call (`/v1/proxy/{secret_id}/{tail_path}?{query}`) upstream over
/// HTTP/2+HTTP/1.1 with real credentials injected and SSE/streaming chunks scrubbed on the fly.
#[allow(clippy::too_many_arguments)]
pub async fn forward_reverse_proxy(
    meta: &SecretMeta,
    method: Method,
    tail_path: &str,
    raw_query: Option<&str>,
    incoming_headers: &HeaderMap,
    mut body_bytes: Vec<u8>,
    store: &SecretStore,
    scrubber: Scrubber,
    audit: &AuditLog,
    lease: Option<&LeaseRecord>,
    panic_locked: bool,
    caller: &CallerContext,
    extra_ca_pem: Option<&[u8]>,
) -> Result<ReverseProxyOutcome, ProxyError> {
    let started = Instant::now();
    let base = meta
        .binding
        .base_url
        .clone()
        .or_else(|| {
            meta.binding
                .allowed_hosts
                .first()
                .map(|h| format!("https://{}", h.trim_start_matches("*.")))
        })
        .ok_or_else(|| {
            ProxyError::PolicyDenied(format!(
                "secret '{}' has neither base_url nor allowed_hosts configured for reverse proxy",
                meta.id
            ))
        })?;

    let trimmed_base = base.trim_end_matches('/');
    let trimmed_tail = tail_path.trim_start_matches('/');
    let mut full_url = if trimmed_tail.is_empty() {
        trimmed_base.to_string()
    } else {
        format!("{trimmed_base}/{trimmed_tail}")
    };
    if let Some(q) = raw_query.filter(|q| !q.is_empty()) {
        full_url.push('?');
        full_url.push_str(q);
    }

    let mut target_url = Url::parse(&full_url)
        .map_err(|e| ProxyError::InvalidRequest(format!("invalid proxy target URL: {e}")))?;
    let host = target_url
        .host_str()
        .ok_or_else(|| ProxyError::InvalidRequest("proxy target missing host".into()))?
        .to_string();
    let path = target_url.path().to_string();

    let decision = evaluate_http(
        meta,
        lease,
        panic_locked,
        AccessMode::ReverseProxy,
        &host,
        method.as_str(),
        &path,
    );
    if !decision.allowed {
        let _ = audit.record(NewAuditEvent {
            session_id: caller.session_id.clone(),
            caller: caller.caller.clone(),
            pid: caller.pid,
            secret_id: Some(meta.id.clone()),
            action: "reverse_proxy".into(),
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

    let secret = store
        .get(&meta.id)
        .ok_or_else(|| ProxyError::SecretNotFound(meta.id.clone()))?;

    let mut out_headers = HeaderMap::new();
    let custom_auth_header = match &meta.binding.injection {
        InjectionSpec::Header { name, .. } => Some(name.to_ascii_lowercase()),
        _ => None,
    };
    for (k, v) in incoming_headers {
        let lower = k.as_str().to_ascii_lowercase();
        if STRIP_REQUEST_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if custom_auth_header.as_deref() == Some(lower.as_str()) {
            continue;
        }
        out_headers.insert(k.clone(), v.clone());
    }

    // If credentials are injected via query param, strip any incoming placeholder param of the same name.
    if let InjectionSpec::Query { param } = &meta.binding.injection {
        let kept: Vec<(String, String)> = target_url
            .query_pairs()
            .filter(|(k, _)| k.as_ref() != param.as_str())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        target_url.set_query(None);
        if !kept.is_empty() {
            let mut pairs = target_url.query_pairs_mut();
            for (k, v) in kept {
                pairs.append_pair(&k, &v);
            }
        }
    }

    apply_injection(
        &meta.binding.injection,
        &secret,
        store,
        &mut target_url,
        &mut out_headers,
        &mut body_bytes,
    )?;

    let client = build_safe_http_client(Some(host.clone()), 120, extra_ca_pem)?;
    let mut req_builder = client
        .request(method.clone(), target_url)
        .headers(out_headers);
    if !body_bytes.is_empty() {
        req_builder = req_builder.body(body_bytes);
    }

    let upstream_resp = req_builder
        .send()
        .await
        .map_err(|e| ProxyError::Upstream(scrubber.scrub_text(&e.to_string()).text))?;

    let status = upstream_resp.status();
    let mut resp_headers = HeaderMap::new();
    let mut header_scrubs = 0usize;
    for (k, v) in upstream_resp.headers() {
        let lower = k.as_str().to_ascii_lowercase();
        if STRIP_RESPONSE_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if let Ok(s) = v.to_str() {
            let scrubbed = scrubber.scrub_text(s);
            header_scrubs += scrubbed.count;
            if let Ok(hv) = HeaderValue::from_str(&scrubbed.text) {
                resp_headers.insert(k.clone(), hv);
            }
        } else {
            resp_headers.insert(k.clone(), v.clone());
        }
    }
    if let Some(ref warn) = decision.warning
        && let Ok(hv) = HeaderValue::from_str(warn)
    {
        resp_headers.insert(HeaderName::from_static("x-agent-secrets-warning"), hv);
    }

    let _ = audit.record(NewAuditEvent {
        session_id: caller.session_id.clone(),
        caller: caller.caller.clone(),
        pid: caller.pid,
        secret_id: Some(meta.id.clone()),
        action: "reverse_proxy".into(),
        target_host: Some(host),
        method: Some(method.to_string()),
        path: Some(path),
        decision: AuditDecision::Allow,
        reason: decision.reason,
        status_code: Some(status.as_u16()),
        scrubbed_count: header_scrubs,
        latency_ms: started.elapsed().as_millis() as u64,
    });

    // Stream chunks back through a rolling-window StreamScrubber so secrets split across
    // SSE/chunk boundaries are scrubbed without delaying normal tokens or splitting UTF-8.
    let upstream_stream = upstream_resp.bytes_stream();
    let stream_scrubber = Some(scrubber.stream());
    let byte_stream = futures::stream::unfold(
        (upstream_stream, stream_scrubber),
        |(mut upstream, mut maybe_scrubber)| async move {
            loop {
                match upstream.next().await {
                    Some(Ok(bytes)) => {
                        if let Some(ref mut ss) = maybe_scrubber {
                            let (cleaned, _) = ss.push(&bytes);
                            if cleaned.is_empty() {
                                continue;
                            }
                            return Some((Ok(Bytes::from(cleaned)), (upstream, maybe_scrubber)));
                        }
                        return None;
                    }
                    Some(Err(err)) => {
                        let msg = maybe_scrubber
                            .as_ref()
                            .map(|ss| ss.scrubber().scrub_text(&err.to_string()).text)
                            .unwrap_or_else(|| err.to_string());
                        return Some((Err(std::io::Error::other(msg)), (upstream, None)));
                    }
                    None => {
                        let ss = maybe_scrubber.take()?;
                        let (tail, _) = ss.finish();
                        if tail.is_empty() {
                            return None;
                        }
                        return Some((Ok(Bytes::from(tail)), (upstream, None)));
                    }
                }
            }
        },
    );

    Ok(ReverseProxyOutcome {
        status,
        headers: resp_headers,
        body_stream: Box::pin(byte_stream),
        warning: decision.warning,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, routing::get};
    use secrecy::SecretString;
    use secrets_registry::infer_secret_meta;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn should_scrub_secret_split_across_sse_chunks_without_stalling_normal_tokens() {
        let real_secret = "sk-sse-split-secret-555666777";
        let store = SecretStore::in_memory();
        store
            .set("OPENAI_API_KEY", SecretString::from(real_secret))
            .unwrap();
        let audit = AuditLog::in_memory(64);

        let (chunk_tx, chunk_rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(8);

        // Start a local SSE upstream controlled by `chunk_tx`.
        let shared_rx = std::sync::Arc::new(tokio::sync::Mutex::new(Some(chunk_rx)));
        let app = Router::new().route(
            "/v1/stream",
            get({
                let shared_rx = shared_rx.clone();
                move || {
                    let shared_rx = shared_rx.clone();
                    async move {
                        let rx = shared_rx.lock().await.take().unwrap();
                        let stream = futures::stream::unfold(rx, |mut r| async move {
                            r.recv().await.map(|item| (item, r))
                        });
                        axum::response::Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .body(Body::from_stream(stream))
                            .unwrap()
                    }
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut meta = infer_secret_meta("OPENAI_API_KEY");
        meta.binding.allowed_hosts = vec!["127.0.0.1".into()];
        meta.binding.base_url = Some(format!("http://{addr}"));

        let scrubber = Scrubber::from_secrets(&store.all_for_scrubbing());
        let caller = CallerContext {
            session_id: "sess-sse".into(),
            caller: "test".into(),
            pid: None,
        };

        // Send initial normal SSE event before reading stream.
        chunk_tx
            .send(Ok(Bytes::from_static(b"data: {\"delta\":\"hello\"}\n\n")))
            .await
            .unwrap();

        let outcome = forward_reverse_proxy(
            &meta,
            Method::GET,
            "v1/stream",
            None,
            &HeaderMap::new(),
            Vec::new(),
            &store,
            scrubber,
            &audit,
            None,
            false,
            &caller,
            None,
        )
        .await
        .unwrap();
        assert_eq!(outcome.status, StatusCode::OK);

        let mut body_stream = outcome.body_stream;

        // First normal SSE chunk must arrive immediately while stream is still open!
        let first = tokio::time::timeout(std::time::Duration::from_secs(2), body_stream.next())
            .await
            .expect("normal SSE chunk stalled waiting for EOF")
            .unwrap()
            .unwrap();
        assert_eq!(
            String::from_utf8(first.to_vec()).unwrap(),
            "data: {\"delta\":\"hello\"}\n\n"
        );

        // Now stream the real secret split across 3 chunks + split multibyte UTF-8 🚀.
        chunk_tx
            .send(Ok(Bytes::from("data: leak=sk-sse-split-")))
            .await
            .unwrap();
        chunk_tx.send(Ok(Bytes::from("secret-555"))).await.unwrap();
        chunk_tx
            .send(Ok(Bytes::from_static(b"666777 \xF0\x9F")))
            .await
            .unwrap();
        chunk_tx
            .send(Ok(Bytes::from_static(b"\x9A\x80\n\n")))
            .await
            .unwrap();
        drop(chunk_tx);

        let mut collected = Vec::new();
        while let Some(item) =
            tokio::time::timeout(std::time::Duration::from_secs(2), body_stream.next())
                .await
                .expect("stream timed out")
        {
            let bytes = item.unwrap();
            assert!(
                std::str::from_utf8(&bytes).is_ok(),
                "each emitted chunk must be valid UTF-8"
            );
            collected.extend_from_slice(&bytes);
        }

        let text = String::from_utf8(collected).unwrap();
        assert!(!text.contains(real_secret), "raw secret leaked: {text}");
        assert_eq!(text, "data: leak=[REDACTED:OPENAI_API_KEY] 🚀\n\n");
    }
}
