use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use secrets_audit::{AuditEntry, ChainVerification};
use secrets_mcp::{McpBrokerBackend, McpRequestAuth, SecretListFilter};
use secrets_proxy::broker::{BrokerHttpRequest, BrokerHttpResponse, CheckResult};
use secrets_proxy::exec::{ExecRequest, ExecResponse};
use secrets_proxy::render::{RenderExecRequest, RenderExecResponse};
use secrets_proxy::sign::{SignAlgorithm, SignOutput, SignatureEncoding};
use secrets_registry::{ExecMode, ExecProfile, LeaseSummary, SecretMeta, SecretStatus};
use serde::de::DeserializeOwned;
use tokio::net::UnixStream;

use crate::lifecycle::ensure_daemon_running;
use crate::paths::DaemonPaths;
use crate::server::{
    ApiErrorBody, CreateLeaseRequest, CreateLeaseResponse, GitCredentialRequest,
    GitCredentialResponse, ImportRequest, ImportResponse, RevealResponse, RotateSecretRequest,
    RotateSecretResponse, SetStatusRequest, UpdatePolicyRequest, UpsertSecretRequest,
};
use crate::state::{HealthResponse, PlaceholderMintResponse};

/// Thin typed client communicating with the daemon over Unix Domain Sockets.
/// Automatically starts the daemon on first use when `auto_start` is true.
#[derive(Clone)]
pub struct DaemonClient {
    paths: DaemonPaths,
    exe_path: PathBuf,
    lease_token: Option<String>,
    caller: String,
    auto_start: bool,
}

impl DaemonClient {
    pub fn new(paths: DaemonPaths, exe_path: PathBuf) -> Self {
        let lease_token = std::env::var("AGENT_SECRETS_TOKEN").ok();
        let caller = std::env::var("AGENT_SECRETS_CALLER").unwrap_or_else(|_| "asec-cli".into());
        Self {
            paths,
            exe_path,
            lease_token,
            caller,
            auto_start: true,
        }
    }

    pub fn with_auto_start(mut self, enabled: bool) -> Self {
        self.auto_start = enabled;
        self
    }

    pub fn with_caller(mut self, caller: impl Into<String>) -> Self {
        self.caller = caller.into();
        self
    }

    pub fn with_lease_token(mut self, token: Option<String>) -> Self {
        self.lease_token = token;
        self
    }

    pub fn paths(&self) -> &DaemonPaths {
        &self.paths
    }

    async fn maybe_start(&self) -> anyhow::Result<()> {
        if self.auto_start {
            ensure_daemon_running(&self.paths, &self.exe_path).await?;
        }
        Ok(())
    }

    async fn agent_json<Resp: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> anyhow::Result<Resp> {
        self.maybe_start().await?;
        uds_json_request(
            &self.paths.agent_sock,
            method,
            path,
            body,
            self.lease_token.as_deref(),
            &self.caller,
            Duration::from_secs(120),
        )
        .await
    }

    async fn admin_json<Resp: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> anyhow::Result<Resp> {
        self.maybe_start().await?;
        uds_json_request(
            &self.paths.admin_sock,
            method,
            path,
            body,
            None,
            &self.caller,
            Duration::from_secs(60),
        )
        .await
    }

    // ---------- Agent operations ----------

    pub async fn health(&self) -> anyhow::Result<HealthResponse> {
        probe_health_uds(&self.paths.agent_sock, Duration::from_millis(500)).await
    }

    pub async fn ensure_started(&self) -> anyhow::Result<HealthResponse> {
        ensure_daemon_running(&self.paths, &self.exe_path).await
    }

    pub async fn list_secrets(&self, filter: &SecretListFilter) -> anyhow::Result<Vec<SecretMeta>> {
        let mut qs = Vec::new();
        if let Some(ref t) = filter.tag {
            qs.push(format!("tag={}", urlencoding_simple(t)));
        }
        if let Some(ref p) = filter.project {
            qs.push(format!("project={}", urlencoding_simple(p)));
        }
        if let Some(ref q) = filter.query {
            qs.push(format!("query={}", urlencoding_simple(q)));
        }
        let path = if qs.is_empty() {
            "/v1/secrets".to_string()
        } else {
            format!("/v1/secrets?{}", qs.join("&"))
        };
        self.agent_json(Method::GET, &path, None).await
    }

    pub async fn describe_secret(&self, id: &str) -> anyhow::Result<SecretMeta> {
        self.agent_json(Method::GET, &format!("/v1/secrets/{id}"), None)
            .await
    }

    pub async fn list_profiles(&self) -> anyhow::Result<Vec<ExecProfile>> {
        self.agent_json(Method::GET, "/v1/profiles", None).await
    }

    pub async fn http_request(
        &self,
        req: &BrokerHttpRequest,
    ) -> anyhow::Result<BrokerHttpResponse> {
        self.agent_json(Method::POST, "/v1/http", Some(serde_json::to_value(req)?))
            .await
    }

    pub async fn sign(
        &self,
        secret_id: &str,
        algorithm: SignAlgorithm,
        encoding: SignatureEncoding,
        payload: &str,
    ) -> anyhow::Result<SignOutput> {
        self.agent_json(
            Method::POST,
            "/v1/sign",
            Some(serde_json::json!({
                "secret_id": secret_id,
                "algorithm": algorithm,
                "encoding": encoding,
                "payload": payload,
            })),
        )
        .await
    }

    pub async fn exec(&self, req: &ExecRequest) -> anyhow::Result<ExecResponse> {
        self.agent_json(Method::POST, "/v1/exec", Some(serde_json::to_value(req)?))
            .await
    }

    pub async fn render(&self, req: &RenderExecRequest) -> anyhow::Result<RenderExecResponse> {
        self.agent_json(Method::POST, "/v1/render", Some(serde_json::to_value(req)?))
            .await
    }

    pub async fn verify_token(&self, token: &str) -> anyhow::Result<bool> {
        self.maybe_start().await?;
        let res: anyhow::Result<serde_json::Value> = uds_json_request(
            &self.paths.agent_sock,
            Method::GET,
            "/v1/auth/verify",
            None,
            Some(token),
            &self.caller,
            Duration::from_secs(5),
        )
        .await;
        Ok(res.is_ok())
    }

    pub async fn check(&self, secret_id: Option<&str>) -> anyhow::Result<Vec<CheckResult>> {
        let path = match secret_id {
            Some(id) => format!("/v1/check?secret_id={}", urlencoding_simple(id)),
            None => "/v1/check".into(),
        };
        self.agent_json(Method::POST, &path, None).await
    }

    pub async fn mint_placeholders(
        &self,
        secrets: &[String],
    ) -> anyhow::Result<PlaceholderMintResponse> {
        self.agent_json(
            Method::POST,
            "/v1/placeholders",
            Some(serde_json::json!({ "secrets": secrets })),
        )
        .await
    }

    pub async fn audit(
        &self,
        limit: usize,
        secret_id: Option<&str>,
        denied_only: bool,
    ) -> anyhow::Result<Vec<AuditEntry>> {
        let mut qs = vec![format!("limit={limit}")];
        if let Some(sid) = secret_id {
            qs.push(format!("secret_id={}", urlencoding_simple(sid)));
        }
        if denied_only {
            qs.push("denied_only=true".into());
        }
        self.agent_json(Method::GET, &format!("/v1/audit?{}", qs.join("&")), None)
            .await
    }

    // ---------- Admin operations (admin.sock only) ----------

    pub async fn admin_import(&self, dry_run: bool) -> anyhow::Result<ImportResponse> {
        self.admin_json(
            Method::POST,
            "/admin/v1/import",
            Some(serde_json::to_value(ImportRequest { dry_run })?),
        )
        .await
    }

    pub async fn admin_upsert_secret(
        &self,
        req: &UpsertSecretRequest,
    ) -> anyhow::Result<SecretMeta> {
        self.admin_json(
            Method::POST,
            "/admin/v1/secrets",
            Some(serde_json::to_value(req)?),
        )
        .await
    }

    pub async fn admin_rotate_secret(
        &self,
        id: &str,
        req: &RotateSecretRequest,
    ) -> anyhow::Result<RotateSecretResponse> {
        self.admin_json(
            Method::POST,
            &format!("/admin/v1/secrets/{id}/rotate"),
            Some(serde_json::to_value(req)?),
        )
        .await
    }

    pub async fn admin_rollback_secret(&self, id: &str) -> anyhow::Result<serde_json::Value> {
        self.admin_json(
            Method::POST,
            &format!("/admin/v1/secrets/{id}/rollback"),
            None,
        )
        .await
    }

    pub async fn admin_set_status(
        &self,
        id: &str,
        status: SecretStatus,
        replaced_by: Option<String>,
    ) -> anyhow::Result<SecretMeta> {
        self.admin_json(
            Method::POST,
            &format!("/admin/v1/secrets/{id}/status"),
            Some(serde_json::to_value(SetStatusRequest {
                status,
                replaced_by,
            })?),
        )
        .await
    }

    pub async fn admin_delete_secret(&self, id: &str) -> anyhow::Result<serde_json::Value> {
        self.admin_json(Method::DELETE, &format!("/admin/v1/secrets/{id}"), None)
            .await
    }

    pub async fn admin_update_policy(
        &self,
        id: &str,
        req: &UpdatePolicyRequest,
    ) -> anyhow::Result<SecretMeta> {
        self.admin_json(
            Method::POST,
            &format!("/admin/v1/secrets/{id}/policy"),
            Some(serde_json::to_value(req)?),
        )
        .await
    }

    pub async fn admin_upsert_profile(&self, profile: &ExecProfile) -> anyhow::Result<ExecProfile> {
        self.admin_json(
            Method::POST,
            "/admin/v1/profiles",
            Some(serde_json::to_value(profile)?),
        )
        .await
    }

    pub async fn admin_delete_profile(&self, name: &str) -> anyhow::Result<serde_json::Value> {
        self.admin_json(Method::DELETE, &format!("/admin/v1/profiles/{name}"), None)
            .await
    }

    pub async fn admin_create_lease(
        &self,
        req: &CreateLeaseRequest,
    ) -> anyhow::Result<CreateLeaseResponse> {
        self.admin_json(
            Method::POST,
            "/admin/v1/leases",
            Some(serde_json::to_value(req)?),
        )
        .await
    }

    pub async fn admin_list_leases(&self) -> anyhow::Result<Vec<LeaseSummary>> {
        self.admin_json(Method::GET, "/admin/v1/leases", None).await
    }

    pub async fn admin_revoke_lease(&self, id: &str) -> anyhow::Result<LeaseSummary> {
        self.admin_json(Method::DELETE, &format!("/admin/v1/leases/{id}"), None)
            .await
    }

    pub async fn admin_panic(&self) -> anyhow::Result<serde_json::Value> {
        self.admin_json(Method::POST, "/admin/v1/panic", None).await
    }

    pub async fn admin_unpanic(&self) -> anyhow::Result<serde_json::Value> {
        self.admin_json(Method::POST, "/admin/v1/unpanic", None)
            .await
    }

    pub async fn admin_reveal(&self, id: &str) -> anyhow::Result<RevealResponse> {
        self.admin_json(Method::POST, &format!("/admin/v1/reveal/{id}"), None)
            .await
    }

    pub async fn admin_git_credential(&self, host: &str) -> anyhow::Result<GitCredentialResponse> {
        self.admin_json(
            Method::POST,
            "/admin/v1/git-credential",
            Some(serde_json::to_value(GitCredentialRequest {
                host: host.to_string(),
            })?),
        )
        .await
    }

    pub async fn admin_verify_audit(&self) -> anyhow::Result<ChainVerification> {
        self.admin_json(Method::GET, "/admin/v1/audit/verify", None)
            .await
    }

    pub async fn admin_reload(&self) -> anyhow::Result<serde_json::Value> {
        self.admin_json(Method::POST, "/admin/v1/reload", None)
            .await
    }

    pub async fn admin_shutdown(&self) -> anyhow::Result<serde_json::Value> {
        uds_json_request(
            &self.paths.admin_sock,
            Method::POST,
            "/admin/v1/shutdown",
            None,
            None,
            &self.caller,
            Duration::from_secs(3),
        )
        .await
    }
    fn with_mcp_auth(&self, auth: &McpRequestAuth) -> Self {
        let mut scoped = self.clone();
        if auth.bearer_token.is_some() {
            scoped.lease_token = auth.bearer_token.clone();
        }
        if let Some(ref c) = auth.caller {
            scoped.caller = c.clone();
        }
        scoped
    }
}

#[async_trait]
impl McpBrokerBackend for DaemonClient {
    async fn list_secrets(
        &self,
        filter: SecretListFilter,
        auth: &McpRequestAuth,
    ) -> Result<Vec<SecretMeta>, String> {
        self.with_mcp_auth(auth)
            .list_secrets(&filter)
            .await
            .map_err(|e| e.to_string())
    }

    async fn describe_secret(
        &self,
        secret_id: &str,
        auth: &McpRequestAuth,
    ) -> Result<Option<SecretMeta>, String> {
        match self.with_mcp_auth(auth).describe_secret(secret_id).await {
            Ok(meta) => Ok(Some(meta)),
            Err(e) if e.to_string().contains("not found") => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn list_profiles(&self, auth: &McpRequestAuth) -> Result<Vec<ExecProfile>, String> {
        self.with_mcp_auth(auth)
            .list_profiles()
            .await
            .map_err(|e| e.to_string())
    }

    async fn http_request(
        &self,
        req: BrokerHttpRequest,
        auth: &McpRequestAuth,
    ) -> Result<BrokerHttpResponse, String> {
        self.with_mcp_auth(auth)
            .http_request(&req)
            .await
            .map_err(|e| e.to_string())
    }

    async fn check_secrets(
        &self,
        secret_id: Option<&str>,
        auth: &McpRequestAuth,
    ) -> Result<Vec<CheckResult>, String> {
        self.with_mcp_auth(auth)
            .check(secret_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn sign_payload(
        &self,
        secret_id: &str,
        algorithm: SignAlgorithm,
        encoding: SignatureEncoding,
        payload: &str,
        auth: &McpRequestAuth,
    ) -> Result<SignOutput, String> {
        self.with_mcp_auth(auth)
            .sign(secret_id, algorithm, encoding, payload)
            .await
            .map_err(|e| e.to_string())
    }

    async fn exec_profile(
        &self,
        profile_name: &str,
        command: Vec<String>,
        stdin: Option<String>,
        auth: &McpRequestAuth,
    ) -> Result<ExecResponse, String> {
        let req = ExecRequest {
            secrets: Vec::new(),
            profile: Some(profile_name.to_string()),
            env_map: std::collections::BTreeMap::new(),
            mode: ExecMode::Auto,
            command,
            cwd: None,
            stdin,
            timeout_secs: Some(60),
        };
        self.with_mcp_auth(auth)
            .exec(&req)
            .await
            .map_err(|e| e.to_string())
    }

    async fn audit_recent(
        &self,
        limit: usize,
        secret_id: Option<&str>,
        denied_only: bool,
        auth: &McpRequestAuth,
    ) -> Result<Vec<AuditEntry>, String> {
        self.with_mcp_auth(auth)
            .audit(limit, secret_id, denied_only)
            .await
            .map_err(|e| e.to_string())
    }
}

pub async fn probe_health_uds(
    sock_path: &Path,
    timeout: Duration,
) -> anyhow::Result<HealthResponse> {
    uds_json_request(
        sock_path,
        Method::GET,
        "/healthz",
        None,
        None,
        "health-probe",
        timeout,
    )
    .await
}

async fn uds_json_request<Resp: DeserializeOwned>(
    sock_path: &Path,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
    bearer: Option<&str>,
    caller: &str,
    timeout: Duration,
) -> anyhow::Result<Resp> {
    tokio::time::timeout(timeout, async move {
        let stream = UnixStream::connect(sock_path).await?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let payload = match body {
            Some(b) => serde_json::to_vec(&b)?,
            None => Vec::new(),
        };

        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::HOST, "localhost")
            .header("x-agent-caller", caller)
            .header("x-agent-pid", std::process::id().to_string());

        if !payload.is_empty() {
            builder = builder.header(http::header::CONTENT_TYPE, "application/json");
        }
        if let Some(tok) = bearer {
            builder = builder.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
        }

        let req = builder.body(Full::new(Bytes::from(payload)))?;
        let resp = sender.send_request(req).await?;
        let status = resp.status();
        let bytes = resp.into_body().collect().await?.to_bytes();

        if !status.is_success() {
            if let Ok(err_body) = serde_json::from_slice::<ApiErrorBody>(&bytes) {
                anyhow::bail!("{}", err_body.error);
            }
            anyhow::bail!(
                "daemon returned HTTP {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&bytes)
            );
        }
        let parsed: Resp = serde_json::from_slice(&bytes)?;
        Ok(parsed)
    })
    .await
    .map_err(|_| anyhow::anyhow!("daemon request timed out after {}ms", timeout.as_millis()))?
}

fn urlencoding_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
