use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
    ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
    ResourceContents, ServerCapabilities, ServerConfig, SubscriptionFilter, Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt, SubscriptionContext};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, ServerHandler};
use schemars::JsonSchema;
use secrets_audit::AuditEntry;
use secrets_proxy::broker::{BrokerHttpRequest, BrokerHttpResponse, CheckResult};
use secrets_proxy::exec::ExecResponse;
use secrets_proxy::sign::{SignAlgorithm, SignOutput, SignatureEncoding};
use secrets_registry::{ExecProfile, InjectionSpec, SecretMeta};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SecretListFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct McpRequestAuth {
    /// Bearer token forwarded from HTTP transport (`Authorization: Bearer ...` or `x-agent-secrets-token`).
    pub bearer_token: Option<String>,
    /// Optional caller label forwarded from `x-agent-caller`.
    pub caller: Option<String>,
}

/// Zero-raw-secret backend interface implemented by either the in-process daemon state
/// (for Streamable HTTP `/mcp`) or the UDS daemon client (for `asec mcp serve` stdio/HTTP).
#[async_trait]
pub trait McpBrokerBackend: Send + Sync + 'static {
    async fn list_secrets(
        &self,
        filter: SecretListFilter,
        auth: &McpRequestAuth,
    ) -> Result<Vec<SecretMeta>, String>;
    async fn describe_secret(
        &self,
        secret_id: &str,
        auth: &McpRequestAuth,
    ) -> Result<Option<SecretMeta>, String>;
    async fn list_profiles(&self, auth: &McpRequestAuth) -> Result<Vec<ExecProfile>, String>;
    async fn http_request(
        &self,
        req: BrokerHttpRequest,
        auth: &McpRequestAuth,
    ) -> Result<BrokerHttpResponse, String>;
    async fn check_secrets(
        &self,
        secret_id: Option<&str>,
        auth: &McpRequestAuth,
    ) -> Result<Vec<CheckResult>, String>;
    async fn sign_payload(
        &self,
        secret_id: &str,
        algorithm: SignAlgorithm,
        encoding: SignatureEncoding,
        payload: &str,
        auth: &McpRequestAuth,
    ) -> Result<SignOutput, String>;
    async fn exec_profile(
        &self,
        profile_name: &str,
        command: Vec<String>,
        stdin: Option<String>,
        auth: &McpRequestAuth,
    ) -> Result<ExecResponse, String>;
    async fn audit_recent(
        &self,
        limit: usize,
        secret_id: Option<&str>,
        denied_only: bool,
        auth: &McpRequestAuth,
    ) -> Result<Vec<AuditEntry>, String>;
    fn subscribe_catalog_changes(&self) -> Option<broadcast::Receiver<()>> {
        None
    }
}

#[derive(Clone)]
pub struct SecretsMcpServer {
    backend: Arc<dyn McpBrokerBackend>,
}

impl SecretsMcpServer {
    pub fn new(backend: Arc<dyn McpBrokerBackend>) -> Self {
        Self { backend }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ListArgs {
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    query: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
struct ListOutput {
    secrets: Vec<SecretMeta>,
    count: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DescribeArgs {
    /// Secret identifier (e.g. OPENAI_API_KEY). Never pass raw secret values.
    secret_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct HttpToolArgs {
    /// Secret identifier to inject (e.g. OPENAI_API_KEY).
    secret_id: String,
    /// HTTP method (GET, POST, PUT, PATCH, DELETE).
    method: String,
    /// Full destination URL (host must match secret's allowed_hosts policy).
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    query: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    /// Optional compact injection override (bearer | header:NAME | query:PARAM | json:PATH | form:FIELD).
    #[serde(default)]
    inject: Option<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CheckArgs {
    /// Specific secret ID to check, or omit to check all configured healthchecks.
    #[serde(default)]
    secret_id: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
struct CheckListOutput {
    results: Vec<CheckResult>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SignArgs {
    secret_id: String,
    algorithm: SignAlgorithm,
    #[serde(default)]
    encoding: SignatureEncoding,
    payload: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ExecProfileArgs {
    /// Named profile defined in registry.toml (see secrets://profiles).
    profile: String,
    /// Command and arguments to execute (e.g. ["psql", "-c", "SELECT 1"]).
    command: Vec<String>,
    #[serde(default)]
    stdin: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct AuditArgs {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    secret_id: Option<String>,
    #[serde(default)]
    denied_only: Option<bool>,
}

#[derive(Debug, Serialize, JsonSchema)]
struct AuditListOutput {
    entries: Vec<AuditEntry>,
}

fn schema_object<T: JsonSchema>() -> Arc<JsonObject> {
    let schema = schemars::schema_for!(T);
    let value =
        serde_json::to_value(schema).unwrap_or_else(|_| serde_json::json!({"type": "object"}));
    let obj = value.as_object().cloned().unwrap_or_default();
    Arc::new(obj)
}

fn build_tool_list() -> Vec<Tool> {
    let mut t_list = Tool::new(
        "secrets_list",
        "List available secret IDs and safe non-secret metadata (provider, allowed_hosts, injection style, lifecycle status). Never returns raw secret values.",
        schema_object::<ListArgs>(),
    );
    t_list.title = Some("List Secrets Metadata".into());
    t_list.output_schema = Some(schema_object::<ListOutput>());
    t_list.annotations = Some(
        ToolAnnotations::with_title("List Secrets Metadata")
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
    );

    let mut t_describe = Tool::new(
        "secrets_describe",
        "Inspect metadata, allowed_hosts, injection style, and healthcheck configuration for a single secret ID. Never returns raw secret values.",
        schema_object::<DescribeArgs>(),
    );
    t_describe.title = Some("Describe Secret Metadata".into());
    t_describe.output_schema = Some(schema_object::<SecretMeta>());
    t_describe.annotations = Some(
        ToolAnnotations::with_title("Describe Secret Metadata")
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
    );

    let mut t_http = Tool::new(
        "secrets_http_request",
        "Execute an authenticated HTTP/2 request blindly through the local broker. The broker enforces allowed_hosts, injects credentials on the wire, strips cross-host redirects, and scrubs any echoed secrets from the response.",
        schema_object::<HttpToolArgs>(),
    );
    t_http.title = Some("Blind Authenticated HTTP Request".into());
    t_http.output_schema = Some(schema_object::<BrokerHttpResponse>());
    t_http.annotations = Some(
        ToolAnnotations::with_title("Blind Authenticated HTTP Request")
            .read_only(false)
            .destructive(false)
            .idempotent(false)
            .open_world(true),
    );

    let mut t_check = Tool::new(
        "secrets_check",
        "Run configured healthcheck probe(s) blindly to verify whether a secret is currently valid without revealing its value.",
        schema_object::<CheckArgs>(),
    );
    t_check.title = Some("Check Secret Health".into());
    t_check.output_schema = Some(schema_object::<CheckListOutput>());
    t_check.annotations = Some(
        ToolAnnotations::with_title("Check Secret Health")
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(true),
    );

    let mut t_sign = Tool::new(
        "secrets_sign",
        "Compute a blind HMAC-SHA256, HMAC-SHA512, or HS256 JWT signature inside the broker without exposing the signing secret.",
        schema_object::<SignArgs>(),
    );
    t_sign.title = Some("Blind Cryptographic Sign".into());
    t_sign.output_schema = Some(schema_object::<SignOutput>());
    t_sign.annotations = Some(
        ToolAnnotations::with_title("Blind Cryptographic Sign")
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
    );

    let mut t_exec = Tool::new(
        "secrets_exec",
        "Execute a command using a named profile from registry.toml with scoped secret injection (placeholder proxy by default, or scrubbed env/file injection) and redacted stdout/stderr.",
        schema_object::<ExecProfileArgs>(),
    );
    t_exec.title = Some("Scoped Subprocess Execution".into());
    t_exec.output_schema = Some(schema_object::<ExecResponse>());
    t_exec.annotations = Some(
        ToolAnnotations::with_title("Scoped Subprocess Execution")
            .read_only(false)
            .destructive(false)
            .idempotent(false)
            .open_world(true),
    );

    let mut t_audit = Tool::new(
        "secrets_audit_recent",
        "Inspect recent sanitized audit log entries to see why calls were allowed or denied (never includes secret values).",
        schema_object::<AuditArgs>(),
    );
    t_audit.title = Some("Recent Secret Audit Entries".into());
    t_audit.output_schema = Some(schema_object::<AuditListOutput>());
    t_audit.annotations = Some(
        ToolAnnotations::with_title("Recent Secret Audit Entries")
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
    );

    vec![t_list, t_describe, t_http, t_check, t_sign, t_exec, t_audit]
}

fn parse_args<T: for<'de> Deserialize<'de>>(params: &CallToolRequestParams) -> Result<T, McpError> {
    let val = serde_json::Value::Object(params.arguments.clone().unwrap_or_default());
    serde_json::from_value(val)
        .map_err(|e| McpError::invalid_params(format!("invalid tool arguments: {e}"), None))
}

fn ok_structured<T: Serialize>(value: &T) -> Result<CallToolResponse, McpError> {
    let json = serde_json::to_value(value)
        .map_err(|e| McpError::internal_error(format!("serialize error: {e}"), None))?;
    Ok(CallToolResponse::Complete(CallToolResult::structured(json)))
}

fn auth_from_context(context: &RequestContext<RoleServer>) -> McpRequestAuth {
    let Some(parts) = context.extensions.get::<http::request::Parts>() else {
        return McpRequestAuth::default();
    };
    let bearer_token = parts
        .headers
        .get("x-agent-secrets-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            parts
                .headers
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| {
                    s.strip_prefix("Bearer ")
                        .or_else(|| s.strip_prefix("bearer "))
                })
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let caller = parts
        .headers
        .get("x-agent-caller")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    McpRequestAuth {
        bearer_token,
        caller,
    }
}

fn tool_error(msg: impl Into<String>) -> Result<CallToolResponse, McpError> {
    Ok(CallToolResponse::Complete(CallToolResult::error(vec![
        ContentBlock::text(msg.into()),
    ])))
}

impl ServerHandler for SecretsMcpServer {
    fn get_info(&self) -> ServerConfig {
        let caps = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_resources_list_changed()
            .build();
        ServerConfig::new(caps)
            .with_server_info(Implementation::new(
                "agent-secrets",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Use agent-secrets (asec) tools to discover secret IDs and apply credentials blindly via the local broker. \
                 Never read raw secrets files (~/.secrets or configured AGENT_SECRETS_FILE), never embed raw API keys in prompts/configs, and never call `asec reveal` (human break-glass only). \
                 Workflows: use `secrets_list`/`secrets_describe` to inspect keys; `secrets_http_request` for single-key HTTP calls (or `asec http <KEY1> <METHOD> <URL> --extra <KEY2>` for multi-key calls); \
                 `secrets_exec` for named profiles (`secrets://profiles`) or `asec exec -s <KEY> -- <cmd>` for scripts/SDKs (defaults to placeholder proxy mode; use `--mode env` or `--mode fd` for non-HTTP CLIs/databases); \
                 `asec render` for `{{secret:KEY}}` config templates; and `secrets_sign` for blind HMAC/JWT signing. \
                 If a key is missing or denied (403), inspect `secrets_describe` and `secrets_audit_recent` (denied_only: true) and ask the user to run `asec import` or `asec policy` instead of bypassing the broker.",
            )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(build_tool_list()))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        build_tool_list().into_iter().find(|t| t.name == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let auth = auth_from_context(&context);
        match request.name.as_ref() {
            "secrets_list" => {
                let args: ListArgs = parse_args(&request)?;
                match self
                    .backend
                    .list_secrets(
                        SecretListFilter {
                            tag: args.tag,
                            project: args.project,
                            query: args.query,
                        },
                        &auth,
                    )
                    .await
                {
                    Ok(secrets) => {
                        let count = secrets.len();
                        ok_structured(&ListOutput { secrets, count })
                    }
                    Err(e) => tool_error(e),
                }
            }
            "secrets_describe" => {
                let args: DescribeArgs = parse_args(&request)?;
                match self.backend.describe_secret(&args.secret_id, &auth).await {
                    Ok(Some(meta)) => ok_structured(&meta),
                    Ok(None) => tool_error(format!("secret '{}' not found", args.secret_id)),
                    Err(e) => tool_error(e),
                }
            }
            "secrets_http_request" => {
                let args: HttpToolArgs = parse_args(&request)?;
                let inject_override = match args.inject {
                    Some(ref s) => match InjectionSpec::parse_compact(s) {
                        Ok(spec) => Some(spec),
                        Err(err) => return tool_error(err.to_string()),
                    },
                    None => None,
                };
                let req = BrokerHttpRequest {
                    secret_id: args.secret_id,
                    extra_secrets: Vec::new(),
                    method: args.method,
                    url: args.url,
                    headers: args.headers,
                    query: args.query,
                    body: args.body,
                    inject_override,
                    timeout_secs: args.timeout_secs,
                };
                match self.backend.http_request(req, &auth).await {
                    Ok(resp) => ok_structured(&resp),
                    Err(e) => tool_error(e),
                }
            }
            "secrets_check" => {
                let args: CheckArgs = parse_args(&request)?;
                match self
                    .backend
                    .check_secrets(args.secret_id.as_deref(), &auth)
                    .await
                {
                    Ok(results) => ok_structured(&CheckListOutput { results }),
                    Err(e) => tool_error(e),
                }
            }
            "secrets_sign" => {
                let args: SignArgs = parse_args(&request)?;
                match self
                    .backend
                    .sign_payload(
                        &args.secret_id,
                        args.algorithm,
                        args.encoding,
                        &args.payload,
                        &auth,
                    )
                    .await
                {
                    Ok(out) => ok_structured(&out),
                    Err(e) => tool_error(e),
                }
            }
            "secrets_exec" => {
                let args: ExecProfileArgs = parse_args(&request)?;
                match self
                    .backend
                    .exec_profile(&args.profile, args.command, args.stdin, &auth)
                    .await
                {
                    Ok(out) => ok_structured(&out),
                    Err(e) => tool_error(e),
                }
            }
            "secrets_audit_recent" => {
                let args: AuditArgs = parse_args(&request)?;
                match self
                    .backend
                    .audit_recent(
                        args.limit.unwrap_or(20),
                        args.secret_id.as_deref(),
                        args.denied_only.unwrap_or(false),
                        &auth,
                    )
                    .await
                {
                    Ok(entries) => ok_structured(&AuditListOutput { entries }),
                    Err(e) => tool_error(e),
                }
            }
            other => Err(McpError::invalid_params(
                format!("unknown tool '{other}'"),
                None,
            )),
        }
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let catalog = Resource::new("secrets://catalog", "Secret Metadata Catalog")
            .with_description("Non-secret metadata for all registered keys in ~/.secrets")
            .with_mime_type("application/json");

        let profiles = Resource::new("secrets://profiles", "Exec Profiles Catalog")
            .with_description("Named subprocess execution profiles available via secrets_exec")
            .with_mime_type("application/json");

        Ok(ListResourcesResult::with_all_items(vec![catalog, profiles]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let auth = auth_from_context(&context);
        match request.uri.as_str() {
            "secrets://catalog" => {
                let secrets = self
                    .backend
                    .list_secrets(SecretListFilter::default(), &auth)
                    .await
                    .map_err(|e| McpError::internal_error(e, None))?;
                let json = serde_json::to_string_pretty(&secrets)
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                Ok(ReadResourceResponse::Complete(ReadResourceResult::new(
                    vec![ResourceContents::text(json, "secrets://catalog")],
                )))
            }
            "secrets://profiles" => {
                let profiles = self
                    .backend
                    .list_profiles(&auth)
                    .await
                    .map_err(|e| McpError::internal_error(e, None))?;
                let json = serde_json::to_string_pretty(&profiles)
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                Ok(ReadResourceResponse::Complete(ReadResourceResult::new(
                    vec![ResourceContents::text(json, "secrets://profiles")],
                )))
            }
            other => Err(McpError::resource_not_found(
                format!("unknown resource '{other}'"),
                None,
            )),
        }
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        if self.backend.subscribe_catalog_changes().is_some() {
            Some(requested.clone())
        } else {
            None
        }
    }

    async fn listen(&self, context: SubscriptionContext) -> Result<(), McpError> {
        let Some(mut rx) = self.backend.subscribe_catalog_changes() else {
            context.cancelled().await;
            return Ok(());
        };
        loop {
            tokio::select! {
                _ = context.cancelled() => break,
                res = rx.recv() => {
                    match res {
                        Ok(()) => {
                            let _ = context.sink().notify_resource_list_changed().await;
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let _ = context.sink().notify_resource_list_changed().await;
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
        Ok(())
    }
}

/// Runs the MCP server over `stdio` (supporting MCP 2026-07-28 + 2025-11-25 clients).
pub async fn serve_stdio(backend: Arc<dyn McpBrokerBackend>) -> anyhow::Result<()> {
    let server = SecretsMcpServer::new(backend);
    let running = server.serve(rmcp::transport::stdio_pipes()).await?;
    running.waiting().await?;
    Ok(())
}

/// Builds a Tower `StreamableHttpService` for mounting at `/mcp` inside the always-on daemon.
pub fn build_streamable_http_service(
    backend: Arc<dyn McpBrokerBackend>,
    shutdown: CancellationToken,
) -> StreamableHttpService<SecretsMcpServer, LocalSessionManager> {
    let mut config = StreamableHttpServerConfig::default();
    config.cancellation_token = shutdown;
    config.json_response = true;
    // Reject cross-origin browser requests on loopback Streamable HTTP.
    let config = config.enforce_origin_validation();

    StreamableHttpService::new(
        move || Ok(SecretsMcpServer::new(backend.clone())),
        Arc::new(LocalSessionManager::default()),
        config,
    )
}
