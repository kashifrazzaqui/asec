use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::routing::{any, get};
use axum::{Router, response::Response};
use bytes::Bytes;
use futures::StreamExt;
use http::StatusCode;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto as hyper_auto;
use secrecy::SecretString;
use secrets_daemon::server::start_cloud_sidecar;
use secrets_daemon::{
    AdminListenerConfig, DaemonState, DebugResponse, DebugToggleRequest,
    RotateSessionSecretRequest, RotateSessionSecretResponse, SeedSecretSpec, SeedSessionRequest,
    SeedSessionResponse, SidecarConfig, WipeSessionResponse,
};
use secrets_proxy::mitm::LocalCa;
use secrets_registry::InjectionSpec;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn asec_bin() -> &'static str {
    env!("CARGO_BIN_EXE_asec")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn should_enforce_cloud_sidecar_lifecycle_seed_proxy_rotate_sse_scrub_and_wipe() {
    // 1. Start mock HTTP + SSE upstream (echoes x-api-key header, plus controllable split SSE route).
    let (sse_tx, sse_rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let shared_sse_rx = Arc::new(tokio::sync::Mutex::new(Some(sse_rx)));
    let last_received_auth = Arc::new(Mutex::new(String::new()));
    let auth_capture = last_received_auth.clone();

    let upstream_app = Router::new()
        .route(
            "/v1/messages",
            any(move |req: Request| {
                let auth_capture = auth_capture.clone();
                async move {
                    let key = req
                        .headers()
                        .get("x-api-key")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    *auth_capture.lock().unwrap() = key.clone();
                    format!("{{\"ok\":true,\"echo\":\"{key}\"}}")
                }
            }),
        )
        .route(
            "/v1/sse-split",
            get({
                let shared_sse_rx = shared_sse_rx.clone();
                move || {
                    let shared_sse_rx = shared_sse_rx.clone();
                    async move {
                        let rx = shared_sse_rx.lock().await.take().unwrap();
                        let stream = futures::stream::unfold(rx, |mut r| async move {
                            r.recv().await.map(|item| (item, r))
                        });
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .body(Body::from_stream(stream))
                            .unwrap()
                    }
                }
            }),
        );

    let http_upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_upstream_addr = http_upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(http_upstream_listener, upstream_app)
            .await
            .unwrap();
    });

    // 2. Start mock HTTPS upstream (for Selective CONNECT MITM test using purely in-memory CA).
    let upstream_ca = LocalCa::in_memory().unwrap();
    let upstream_tls_cfg = upstream_ca.server_config_for_host("127.0.0.1").unwrap();
    let https_upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_upstream_addr = https_upstream_listener.local_addr().unwrap();
    let upstream_acceptor = TlsAcceptor::from(upstream_tls_cfg);
    tokio::spawn(async move {
        while let Ok((stream, _)) = https_upstream_listener.accept().await {
            let acc = upstream_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(stream).await {
                    let io = TokioIo::new(tls);
                    let svc = service_fn(|req: http::Request<Incoming>| async move {
                        let auth = req
                            .headers()
                            .get(http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let body = format!("mitm_echo={auth}");
                        Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(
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

    // 3. Boot strictly in-memory cloud sidecar with non-loopback gateway hosts & TCP Admin auth.
    let admin_token = "cloud-admin-secret-token-4242";
    let mut cfg = SidecarConfig::new(AdminListenerConfig::Tcp {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        bearer_token: SecretString::from(admin_token),
    });
    cfg.http_port = 0;
    cfg.mitm_port = 0;
    cfg.allowed_gateway_hosts = vec![
        "127.0.0.1".into(),
        "egress.internal".into(),
        "fdaa:0:1::3".into(),
    ];
    cfg.public_proxy_host = Some("egress.internal".into());
    cfg.upstream_extra_ca_pem = Some(upstream_ca.ca_cert_pem().as_bytes().to_vec());

    let state = DaemonState::in_memory(&cfg).unwrap();
    assert!(state.store.is_in_memory());
    assert!(state.audit.is_in_memory());
    assert!(state.ca.is_in_memory());

    let running = start_cloud_sidecar(state.clone(), &cfg).await.unwrap();
    let http_addr = running.http_addr;
    let mitm_addr = running.mitm_addr;
    let admin_addr = running.admin_addr.unwrap();

    let client = reqwest::Client::new();

    // 4. Admin plane authentication & Origin hardening checks.
    let unauth = client
        .get(format!("http://{admin_addr}/admin/v1/sessions"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    let wrong_tok = client
        .get(format!("http://{admin_addr}/admin/v1/sessions"))
        .header(http::header::AUTHORIZATION, "Bearer wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_tok.status().as_u16(), 401);

    let origin_blocked = client
        .get(format!("http://{admin_addr}/admin/v1/sessions"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .header(http::header::ORIGIN, "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(origin_blocked.status().as_u16(), 403);

    // 5. Atomic rollback check: one valid secret + one invalid secret commits NOTHING.
    let bad_seed = client
        .post(format!("http://{admin_addr}/admin/v1/sessions"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .json(&SeedSessionRequest {
            session_id: Some("sess-rollback".into()),
            caller: "kcode-cloud".into(),
            project: Some("demo".into()),
            ttl_secs: Some(600),
            allowed_modes: vec![],
            secrets: vec![
                SeedSecretSpec {
                    id: "ANTHROPIC_API_KEY".into(),
                    value: "sk-ant-never-committed-111".into(),
                    provider: None,
                    description: None,
                    allowed_hosts: vec!["127.0.0.1".into()],
                    allowed_methods: vec![],
                    allowed_paths: vec![],
                    base_url: Some(format!("http://{http_upstream_addr}")),
                    base_url_env: None,
                    injection: None,
                    tags: vec![],
                    projects: vec![],
                },
                SeedSecretSpec {
                    id: "INVALID-KEY-NAME".into(),
                    value: "boom".into(),
                    provider: None,
                    description: None,
                    allowed_hosts: vec!["127.0.0.1".into()],
                    allowed_methods: vec![],
                    allowed_paths: vec![],
                    base_url: None,
                    base_url_env: None,
                    injection: None,
                    tags: vec![],
                    projects: vec![],
                },
            ],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_seed.status().as_u16(), 400);
    assert!(state.store.is_empty(), "failed seed must leave store empty");
    assert!(state.list_cloud_sessions().is_empty());

    // 6. Valid atomic batch seed: returns placeholders, advertised egress.internal URLs, and CA PEM (never raw secrets).
    let anthropic_v1 = "sk-ant-cloud-v1-alpha111111";
    let openai_val = "sk-openai-mitm-v1-beta222222";
    let seed_http = client
        .post(format!("http://{admin_addr}/admin/v1/sessions"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .json(&SeedSessionRequest {
            session_id: Some("sess-cloud-1".into()),
            caller: "kcode-cloud-vm".into(),
            project: Some("kcode".into()),
            ttl_secs: Some(600),
            allowed_modes: vec![],
            secrets: vec![
                SeedSecretSpec {
                    id: "ANTHROPIC_API_KEY".into(),
                    value: anthropic_v1.into(),
                    provider: None,
                    description: None,
                    allowed_hosts: vec!["127.0.0.1".into()],
                    allowed_methods: vec![],
                    allowed_paths: vec![],
                    base_url: Some(format!("http://{http_upstream_addr}")),
                    base_url_env: None,
                    injection: Some(InjectionSpec::Header {
                        name: "x-api-key".into(),
                        prefix: None,
                    }),
                    tags: vec!["llm".into()],
                    projects: vec!["kcode".into()],
                },
                SeedSecretSpec {
                    id: "OPENAI_API_KEY".into(),
                    value: openai_val.into(),
                    provider: None,
                    description: None,
                    allowed_hosts: vec!["127.0.0.1".into()],
                    allowed_methods: vec![],
                    allowed_paths: vec![],
                    base_url: Some(format!("https://{https_upstream_addr}")),
                    base_url_env: None,
                    injection: Some(InjectionSpec::Bearer),
                    tags: vec!["llm".into()],
                    projects: vec!["kcode".into()],
                },
            ],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(seed_http.status().as_u16(), 201);
    let seed_raw = seed_http.text().await.unwrap();
    assert!(
        !seed_raw.contains(anthropic_v1),
        "raw secret leaked in seed response"
    );
    assert!(
        !seed_raw.contains(openai_val),
        "raw secret leaked in seed response"
    );
    let seed: SeedSessionResponse = serde_json::from_str(&seed_raw).unwrap();
    assert_eq!(seed.session_id, "sess-cloud-1");
    assert_eq!(seed.secret_ids.len(), 2);
    assert!(seed.ca_cert_pem.contains("BEGIN CERTIFICATE"));
    assert_eq!(
        seed.base_urls.get("ANTHROPIC_BASE_URL").map(String::as_str),
        Some(
            format!(
                "http://egress.internal:{}/v1/proxy/ANTHROPIC_API_KEY",
                http_addr.port()
            )
            .as_str()
        )
    );
    assert_eq!(
        seed.mitm_proxy_url,
        format!("http://egress.internal:{}", mitm_addr.port())
    );
    let ant_ph = seed.placeholders.get("ANTHROPIC_API_KEY").unwrap().clone();
    let oai_ph = seed.placeholders.get("OPENAI_API_KEY").unwrap().clone();
    assert!(ant_ph.starts_with("as_ph_"));
    assert!(oai_ph.starts_with("as_ph_"));

    // Duplicate session_id rejected with 409 Conflict without disturbing active session.
    let dup = client
        .post(format!("http://{admin_addr}/admin/v1/sessions"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .json(&SeedSessionRequest {
            session_id: Some("sess-cloud-1".into()),
            caller: "kcode-cloud-vm".into(),
            project: None,
            ttl_secs: Some(600),
            allowed_modes: vec![],
            secrets: vec![SeedSecretSpec {
                id: "GITHUB_TOKEN".into(),
                value: "ghp_other_token_999".into(),
                provider: None,
                description: None,
                allowed_hosts: vec!["api.github.com".into()],
                allowed_methods: vec![],
                allowed_paths: vec![],
                base_url: None,
                base_url_env: None,
                injection: None,
                tags: vec![],
                projects: vec![],
            }],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status().as_u16(), 409);

    // 7. Reverse proxy with configured non-loopback Host headers (egress.internal + IPv6 6PN) & anti-CSRF checks.
    let ok_egress = client
        .post(format!(
            "http://{http_addr}/v1/proxy/ANTHROPIC_API_KEY/v1/messages"
        ))
        .header(
            http::header::HOST,
            format!("egress.internal:{}", http_addr.port()),
        )
        .header("x-api-key", &ant_ph)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_egress.status().as_u16(), 200);
    let body_v1 = ok_egress.text().await.unwrap();
    assert_eq!(*last_received_auth.lock().unwrap(), anthropic_v1);
    assert!(!body_v1.contains(anthropic_v1));
    assert!(body_v1.contains("[REDACTED:ANTHROPIC_API_KEY]"));

    // IPv6 6PN Host header allowed.
    let ok_ipv6 = client
        .post(format!(
            "http://{http_addr}/v1/proxy/ANTHROPIC_API_KEY/v1/messages"
        ))
        .header(
            http::header::HOST,
            format!("[fdaa:0:1::3]:{}", http_addr.port()),
        )
        .header("x-api-key", &ant_ph)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_ipv6.status().as_u16(), 200);

    // Disallowed Host header rejected 403.
    let bad_host = client
        .post(format!(
            "http://{http_addr}/v1/proxy/ANTHROPIC_API_KEY/v1/messages"
        ))
        .header(http::header::HOST, "evil.rebind.attacker:8765")
        .header("x-api-key", &ant_ph)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_host.status().as_u16(), 403);

    // Browser Origin rejected 403 even with allowed gateway Host.
    let bad_origin = client
        .post(format!(
            "http://{http_addr}/v1/proxy/ANTHROPIC_API_KEY/v1/messages"
        ))
        .header(
            http::header::HOST,
            format!("egress.internal:{}", http_addr.port()),
        )
        .header(http::header::ORIGIN, "https://browser.attacker")
        .header("x-api-key", &ant_ph)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status().as_u16(), 403);

    // Cross-secret placeholder misuse rejected 403.
    let wrong_ph = client
        .post(format!(
            "http://{http_addr}/v1/proxy/OPENAI_API_KEY/v1/messages"
        ))
        .header("x-api-key", &ant_ph)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_ph.status().as_u16(), 403);

    // 8. Selective CONNECT MITM using ephemeral in-memory LocalCa PEM from seed response.
    let proxy_ca = reqwest::Certificate::from_pem(seed.ca_cert_pem.as_bytes()).unwrap();
    let mitm_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{mitm_addr}")).unwrap())
        .add_root_certificate(proxy_ca)
        .build()
        .unwrap();
    let mitm_resp = mitm_client
        .get(format!("https://{https_upstream_addr}/v1/models"))
        .header(http::header::AUTHORIZATION, format!("Bearer {oai_ph}"))
        .send()
        .await
        .unwrap();
    assert_eq!(mitm_resp.status().as_u16(), 200);
    let mitm_text = mitm_resp.text().await.unwrap();
    assert!(!mitm_text.contains(openai_val));
    assert!(mitm_text.contains("[REDACTED:OPENAI_API_KEY]"));

    // 9. Live in-RAM secret rotation WITHOUT dropping lease or placeholder!
    let anthropic_v2 = "sk-ant-cloud-rotated-v2-omega999999";
    let rot_http = client
        .put(format!(
            "http://{admin_addr}/admin/v1/sessions/sess-cloud-1/secrets/ANTHROPIC_API_KEY"
        ))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .json(&RotateSessionSecretRequest {
            value: anthropic_v2.into(),
            extend_ttl_secs: Some(3600),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(rot_http.status().as_u16(), 200);
    let rot_raw = rot_http.text().await.unwrap();
    assert!(
        !rot_raw.contains(anthropic_v2),
        "rotated secret must never be echoed"
    );
    let rot: RotateSessionSecretResponse = serde_json::from_str(&rot_raw).unwrap();
    assert_eq!(rot.version, 2);
    assert_eq!(rot.fingerprint.len(), 8);

    // Same placeholder immediately injects the rotated v2 token!
    let ok_v2 = client
        .post(format!(
            "http://{http_addr}/v1/proxy/ANTHROPIC_API_KEY/v1/messages"
        ))
        .header(
            http::header::HOST,
            format!("egress.internal:{}", http_addr.port()),
        )
        .header("x-api-key", &ant_ph)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_v2.status().as_u16(), 200);
    let body_v2 = ok_v2.text().await.unwrap();
    assert_eq!(*last_received_auth.lock().unwrap(), anthropic_v2);
    assert!(!body_v2.contains(anthropic_v2));
    assert!(body_v2.contains("[REDACTED:ANTHROPIC_API_KEY]"));

    // 10. Streaming SSE response with rotated v2 secret split across 3 chunks + split UTF-8 emoji.
    sse_tx
        .send(Ok(Bytes::from_static(b"data: {\"delta\":\"ready\"}\n\n")))
        .await
        .unwrap();
    let sse_resp = client
        .get(format!(
            "http://{http_addr}/v1/proxy/ANTHROPIC_API_KEY/v1/sse-split"
        ))
        .header(
            http::header::HOST,
            format!("egress.internal:{}", http_addr.port()),
        )
        .header("x-api-key", &ant_ph)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status().as_u16(), 200);
    let mut sse_stream = sse_resp.bytes_stream();

    // First normal SSE chunk arrives immediately while upstream is still open.
    let first_chunk = tokio::time::timeout(Duration::from_secs(2), sse_stream.next())
        .await
        .expect("SSE chunk timed out")
        .unwrap()
        .unwrap();
    assert_eq!(
        String::from_utf8(first_chunk.to_vec()).unwrap(),
        "data: {\"delta\":\"ready\"}\n\n"
    );

    sse_tx
        .send(Ok(Bytes::from("data: sk-ant-cloud-")))
        .await
        .unwrap();
    sse_tx.send(Ok(Bytes::from("rotated-v2-"))).await.unwrap();
    sse_tx
        .send(Ok(Bytes::from_static(b"omega999999 \xF0\x9F")))
        .await
        .unwrap();
    sse_tx
        .send(Ok(Bytes::from_static(b"\x9A\x80\n\n")))
        .await
        .unwrap();
    drop(sse_tx);

    let mut sse_rest = Vec::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(2), sse_stream.next())
        .await
        .expect("SSE tail timed out")
    {
        let bytes = chunk.unwrap();
        assert!(std::str::from_utf8(&bytes).is_ok());
        sse_rest.extend_from_slice(&bytes);
    }
    let sse_text = String::from_utf8(sse_rest).unwrap();
    assert!(!sse_text.contains(anthropic_v2));
    assert_eq!(sse_text, "data: [REDACTED:ANTHROPIC_API_KEY] 🚀\n\n");

    // 11. Runtime-toggleable live debug snapshot & live SSE audit stream.
    let dbg_off: DebugResponse = client
        .get(format!("http://{admin_addr}/admin/v1/debug"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!dbg_off.enabled);
    assert!(dbg_off.snapshot.is_none());

    let toggle_on = client
        .post(format!("http://{admin_addr}/admin/v1/debug/toggle"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .json(&DebugToggleRequest { enabled: true })
        .send()
        .await
        .unwrap();
    assert_eq!(toggle_on.status().as_u16(), 200);

    let dbg_on_raw = client
        .get(format!("http://{admin_addr}/admin/v1/debug"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!dbg_on_raw.contains(anthropic_v2));
    assert!(!dbg_on_raw.contains(&ant_ph));
    let dbg_on: DebugResponse = serde_json::from_str(&dbg_on_raw).unwrap();
    assert!(dbg_on.enabled);
    let snap = dbg_on.snapshot.unwrap();
    assert_eq!(snap.mode, "cloud_sidecar");
    assert!(snap.in_memory);
    assert_eq!(snap.secrets_count, 2);
    assert_eq!(snap.active_sessions.len(), 1);

    // Subscribe to live Admin SSE audit stream with backfill=1, then trigger a new live event.
    let audit_sse_resp = client
        .get(format!(
            "http://{admin_addr}/admin/v1/audit/stream?backfill=1"
        ))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(audit_sse_resp.status().as_u16(), 200);
    let mut audit_stream = audit_sse_resp.bytes_stream();

    let backfill_chunk = tokio::time::timeout(Duration::from_secs(2), audit_stream.next())
        .await
        .expect("audit backfill timed out")
        .unwrap()
        .unwrap();
    let backfill_str = String::from_utf8(backfill_chunk.to_vec()).unwrap();
    assert!(backfill_str.contains("event: audit"), "got: {backfill_str}");

    // Trigger live event by toggling debug back off.
    let toggle_off = client
        .post(format!("http://{admin_addr}/admin/v1/debug/toggle"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .json(&DebugToggleRequest { enabled: false })
        .send()
        .await
        .unwrap();
    assert_eq!(toggle_off.status().as_u16(), 200);

    let live_chunk = tokio::time::timeout(Duration::from_secs(2), audit_stream.next())
        .await
        .expect("live audit SSE event timed out")
        .unwrap()
        .unwrap();
    let live_str = String::from_utf8(live_chunk.to_vec()).unwrap();
    assert!(
        live_str.contains("admin_debug_toggle"),
        "expected live debug toggle event, got: {live_str}"
    );
    drop(audit_stream);

    // 12. Healthz & Panic killswitch readiness semantics.
    let hz_ok = client
        .get(format!("http://{http_addr}/healthz"))
        .header(
            http::header::HOST,
            format!("egress.internal:{}", http_addr.port()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(hz_ok.status().as_u16(), 200);

    let panic_res = client
        .post(format!("http://{admin_addr}/admin/v1/panic"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(panic_res.status().as_u16(), 200);

    let hz_locked = client
        .get(format!("http://{http_addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(hz_locked.status().as_u16(), 503);

    let admin_hz_locked = client
        .get(format!("http://{admin_addr}/healthz"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_hz_locked.status().as_u16(), 200);

    let blocked_after_panic = client
        .post(format!(
            "http://{http_addr}/v1/proxy/ANTHROPIC_API_KEY/v1/messages"
        ))
        .header("x-api-key", &ant_ph)
        .send()
        .await
        .unwrap();
    assert!(matches!(blocked_after_panic.status().as_u16(), 401 | 403));

    let unpanic_res = client
        .post(format!("http://{admin_addr}/admin/v1/unpanic"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(unpanic_res.status().as_u16(), 200);
    assert_eq!(
        client
            .get(format!("http://{http_addr}/healthz"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // 13. Wipe session (idempotent) removes secrets from RAM and invalidates placeholders/leases.
    let wipe1: WipeSessionResponse = client
        .delete(format!(
            "http://{admin_addr}/admin/v1/sessions/sess-cloud-1"
        ))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(wipe1.existed);
    assert_eq!(wipe1.secrets_removed, 2);
    assert!(wipe1.lease_revoked);
    assert!(state.store.is_empty());

    // Old lease token is rejected immediately.
    let old_lease_req = client
        .get(format!("http://{http_addr}/v1/secrets"))
        .header(
            http::header::AUTHORIZATION,
            format!("Bearer {}", seed.lease_token),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(old_lease_req.status().as_u16(), 401);

    // Second wipe is idempotent.
    let wipe2: WipeSessionResponse = client
        .delete(format!(
            "http://{admin_addr}/admin/v1/sessions/sess-cloud-1"
        ))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!wipe2.existed);
    assert_eq!(wipe2.secrets_removed, 0);

    // 14. In-memory audit chain verifies intact.
    let audit_verify: serde_json::Value = client
        .get(format!("http://{admin_addr}/admin/v1/audit/verify"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(audit_verify["valid"], true);
    assert!(audit_verify["entries_checked"].as_u64().unwrap() >= 6);

    running.shutdown();
    running.wait().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn should_run_asec_binary_in_cloud_sidecar_mode_with_zero_disk_writes() {
    let empty_home = TempDir::new().unwrap();
    let admin_token = "cli-sidecar-admin-token-9876";

    let mut child = Command::new(asec_bin())
        .args([
            "--http-port",
            "0",
            "--proxy-port",
            "0",
            "daemon",
            "run",
            "--cloud-sidecar",
            "--bind-addr",
            "127.0.0.1",
            "--allowed-hosts",
            "127.0.0.1,egress.internal",
            "--public-host",
            "egress.internal",
            "--admin-addr",
            "127.0.0.1:0",
            "--ready-json",
        ])
        .env("HOME", empty_home.path())
        .env("AGENT_SECRETS_ADMIN_TOKEN", admin_token)
        .env_remove("AGENT_SECRETS_HOME")
        .env_remove("AGENT_SECRETS_FILE")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn asec --cloud-sidecar");

    let stdout = child.stdout.take().unwrap();
    let ready_line = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            reader.read_line(&mut line).map(|_| line)
        }),
    )
    .await
    .expect("timed out waiting for --ready-json line")
    .unwrap()
    .unwrap();

    let ready: serde_json::Value = serde_json::from_str(ready_line.trim())
        .unwrap_or_else(|e| panic!("invalid ready json '{ready_line}': {e}"));
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["mode"], "cloud_sidecar");

    let http_addr = ready["http_addr"].as_str().unwrap();
    let admin_addr = ready["admin_addr"].as_str().unwrap();

    let client = reqwest::Client::new();
    let health: serde_json::Value = client
        .get(format!("http://{http_addr}/healthz"))
        .header(http::header::HOST, "egress.internal")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["mode"], "cloud_sidecar");
    assert_eq!(health["ca_bundle_path"], "");

    // Seed and verify via the live spawned binary.
    let seed_resp = client
        .post(format!("http://{admin_addr}/admin/v1/sessions"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .json(&SeedSessionRequest {
            session_id: Some("cli-smoke-1".into()),
            caller: "cli-test".into(),
            project: None,
            ttl_secs: Some(300),
            allowed_modes: vec![],
            secrets: vec![SeedSecretSpec {
                id: "GITHUB_TOKEN".into(),
                value: "ghp_cli_sidecar_smoke_123456".into(),
                provider: None,
                description: None,
                allowed_hosts: vec![],
                allowed_methods: vec![],
                allowed_paths: vec![],
                base_url: None,
                base_url_env: None,
                injection: None,
                tags: vec![],
                projects: vec![],
            }],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(seed_resp.status().as_u16(), 201);

    // Cleanly shut down via Admin API.
    let shutdown_resp = client
        .post(format!("http://{admin_addr}/admin/v1/shutdown"))
        .header(http::header::AUTHORIZATION, format!("Bearer {admin_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(shutdown_resp.status().as_u16(), 200);

    let status = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || child.wait()),
    )
    .await
    .expect("timed out waiting for sidecar binary to exit")
    .unwrap()
    .unwrap();
    assert!(status.success(), "sidecar exited with {status:?}");

    // Assert strictly zero files or directories were written under HOME.
    let entries: Vec<_> = fs::read_dir(empty_home.path())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(
        entries.is_empty(),
        "cloud sidecar must write zero files to HOME, found: {entries:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn should_reap_expired_sessions_isolate_rotation_and_fail_closed_without_admin_token() {
    // 1. CLI must fail closed when --cloud-sidecar uses TCP admin without a token.
    let out = Command::new(asec_bin())
        .args([
            "daemon",
            "run",
            "--cloud-sidecar",
            "--admin-addr",
            "127.0.0.1:0",
        ])
        .env_remove("AGENT_SECRETS_ADMIN_TOKEN")
        .env_remove("AGENT_SECRETS_ADMIN_TOKEN_FILE")
        .output()
        .expect("failed to run asec");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("AGENT_SECRETS_ADMIN_TOKEN"),
        "expected helpful admin token error, got: {stderr}"
    );

    // 2. Cross-session rotation isolation and expired-session reaping.
    let mut cfg = SidecarConfig::new(AdminListenerConfig::Tcp {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        bearer_token: SecretString::from("reap-admin-token"),
    });
    cfg.http_port = 0;
    cfg.mitm_port = 0;
    let state = DaemonState::in_memory(&cfg).unwrap();

    let s1 = state
        .seed_session(SeedSessionRequest {
            session_id: Some("sess-a".into()),
            caller: "vm-a".into(),
            project: None,
            ttl_secs: Some(120),
            allowed_modes: vec![],
            secrets: vec![SeedSecretSpec {
                id: "OPENAI_API_KEY".into(),
                value: "sk-sess-a-111111".into(),
                provider: None,
                description: None,
                allowed_hosts: vec![],
                allowed_methods: vec![],
                allowed_paths: vec![],
                base_url: None,
                base_url_env: None,
                injection: None,
                tags: vec![],
                projects: vec![],
            }],
        })
        .unwrap();

    let _s2 = state
        .seed_session(SeedSessionRequest {
            session_id: Some("sess-b".into()),
            caller: "vm-b".into(),
            project: None,
            ttl_secs: Some(120),
            allowed_modes: vec![],
            secrets: vec![SeedSecretSpec {
                id: "GITHUB_TOKEN".into(),
                value: "ghp_sess_b_222222".into(),
                provider: None,
                description: None,
                allowed_hosts: vec![],
                allowed_methods: vec![],
                allowed_paths: vec![],
                base_url: None,
                base_url_env: None,
                injection: None,
                tags: vec![],
                projects: vec![],
            }],
        })
        .unwrap();

    // Session B cannot rotate Session A's secret.
    let cross_rot = state.rotate_session_secret(
        "sess-b",
        "OPENAI_API_KEY",
        RotateSessionSecretRequest {
            value: "sk-hijack-999".into(),
            extend_ttl_secs: None,
        },
    );
    assert!(matches!(
        cross_rot,
        Err(secrets_daemon::SessionError::NotFound(_))
    ));

    // Expire sess-a artificially and verify reap_expired_sessions() zeroizes its secret while leaving sess-b intact.
    {
        let mut sessions = state.cloud_sessions.write().unwrap();
        let rec = sessions.get_mut("sess-a").unwrap();
        rec.expires_at = chrono::Utc::now() - chrono::Duration::seconds(5);
    }
    let reaped = state.reap_expired_sessions();
    assert_eq!(reaped, 1);
    assert!(!state.store.contains("OPENAI_API_KEY"));
    assert!(state.store.contains("GITHUB_TOKEN"));
    assert!(
        state
            .placeholders
            .lookup(s1.placeholders.get("OPENAI_API_KEY").unwrap())
            .is_none()
    );
    assert!(state.resolve_lease(Some(&s1.lease_token)).is_err());

    // After reaping, a fresh session can cleanly claim OPENAI_API_KEY again.
    let s3 = state.seed_session(SeedSessionRequest {
        session_id: Some("sess-c".into()),
        caller: "vm-c".into(),
        project: None,
        ttl_secs: Some(120),
        allowed_modes: vec![],
        secrets: vec![SeedSecretSpec {
            id: "OPENAI_API_KEY".into(),
            value: "sk-sess-c-333333".into(),
            provider: None,
            description: None,
            allowed_hosts: vec![],
            allowed_methods: vec![],
            allowed_paths: vec![],
            base_url: None,
            base_url_env: None,
            injection: None,
            tags: vec![],
            projects: vec![],
        }],
    });
    assert!(s3.is_ok());
}
