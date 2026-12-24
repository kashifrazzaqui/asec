use std::collections::BTreeMap;
use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use clap::{Args, Parser, Subcommand, ValueEnum};
use secrecy::SecretString;
use secrets_daemon::lifecycle::{install_background_service, uninstall_background_service};
use secrets_daemon::server::{
    ApiErrorBody, CreateLeaseRequest, RotateSecretRequest, UpdatePolicyRequest,
    UpsertSecretRequest, check_loopback_and_origin, extract_bearer, start_cloud_sidecar,
    start_daemon,
};
use secrets_daemon::sidecar::{
    DEFAULT_AUDIT_STREAM_CAPACITY, DEFAULT_MAX_SESSION_TTL_SECS,
    DEFAULT_SESSION_REAP_INTERVAL_SECS, DEFAULT_SESSION_TTL_SECS, default_allowed_gateway_hosts,
};
use secrets_daemon::{
    AdminListenerConfig, DaemonClient, DaemonConfig, DaemonPaths, DaemonState, PathOverrides,
    SidecarConfig, tilde_display,
};
use secrets_mcp::{SecretListFilter, build_streamable_http_service, serve_stdio};
use secrets_proxy::broker::{BrokerHttpRequest, ExtraSecretBinding};
use secrets_proxy::exec::ExecRequest;
use secrets_proxy::render::RenderExecRequest;
use secrets_proxy::sign::{SignAlgorithm, SignatureEncoding};
use secrets_registry::{ExecMode, ExecProfile, InjectionSpec, SecretStatus};
use secrets_scrubber::Scrubber;
use secrets_store::SecretStore;
use tokio_util::sync::CancellationToken;

#[derive(Parser, Debug)]
#[command(
    name = "asec",
    bin_name = "asec",
    version,
    about = "Safe local secret broker (CLI, HTTP/2 API, Reverse/MITM Proxy, and MCP 2026-07-28)"
)]
pub struct Cli {
    /// Override path to the secrets file (overrides AGENT_SECRETS_FILE and config.toml)
    #[arg(long = "secrets-file", global = true)]
    pub secrets_file: Option<PathBuf>,
    /// Override agent-secrets data directory (overrides AGENT_SECRETS_HOME)
    #[arg(long = "home", global = true)]
    pub home_dir: Option<PathBuf>,
    /// Override local HTTP API / reverse proxy port (overrides AGENT_SECRETS_PORT and config.toml)
    #[arg(long = "http-port", global = true)]
    pub http_port: Option<u16>,
    /// Override local CONNECT MITM proxy port (overrides AGENT_SECRETS_PROXY_PORT and config.toml)
    #[arg(long = "proxy-port", global = true)]
    pub mitm_port: Option<u16>,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// List available secret IDs and non-secret metadata
    List {
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show metadata, allowed hosts, injection style, and lifecycle status for a key
    Describe {
        key: String,
        #[arg(long)]
        json: bool,
    },
    /// Search secret metadata by keyword
    Search {
        query: String,
        #[arg(long)]
        json: bool,
    },
    /// Make a blind authenticated HTTP request through the local broker
    Http {
        key: String,
        method: String,
        url: String,
        /// Extra request headers (`Name: Value`)
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        /// Extra query params (`k=v`)
        #[arg(short = 'q', long = "query")]
        query: Vec<String>,
        /// Request body (prefix with @file to read from file, or `-` for stdin)
        #[arg(short = 'd', long = "data")]
        data: Option<String>,
        /// Override injection style (bearer | header:NAME[:PREFIX] | basic:USER | query:PARAM | json:PATH | form:FIELD | hmac:HEADER[:sha256])
        #[arg(long)]
        inject: Option<String>,
        /// Additional secret bindings (`KEY` or `KEY=INJECT_SPEC`)
        #[arg(long = "extra")]
        extra: Vec<String>,
        #[arg(long)]
        timeout: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Execute a command with discreet scoped secret injection and output scrubbing
    Exec {
        /// Secret ID(s) to inject (can be repeated)
        #[arg(short = 's', long = "secret")]
        secrets: Vec<String>,
        /// Named profile from registry.toml
        #[arg(long)]
        profile: Option<String>,
        /// Injection mode: auto (proxy for HTTP keys), proxy, env, file, fd
        #[arg(long, value_enum, default_value = "auto")]
        mode: CliExecMode,
        #[arg(long)]
        timeout: Option<u64>,
        /// Command and arguments after `--`
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Render a `{{secret:KEY}}` template into an ephemeral 0600 file and run a command
    Render {
        #[arg(long = "in")]
        input: PathBuf,
        /// Env var name that receives the ephemeral rendered file path
        #[arg(long = "as-env")]
        as_env: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Compute a blind HMAC or HS256 JWT signature without revealing the signing secret
    Sign {
        key: String,
        #[arg(long, value_enum, default_value = "hmac-sha256")]
        alg: CliSignAlg,
        #[arg(long, value_enum, default_value = "hex")]
        enc: CliSignEnc,
        /// Payload string (reads stdin when omitted)
        #[arg(short = 'd', long = "data")]
        data: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Run configured healthcheck endpoint(s) blindly to verify key validity
    Check {
        key: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Print safe placeholder `export` commands + proxy env vars for interactive shell/SDK use
    Env {
        #[arg(short = 's', long = "secret", required = true)]
        secrets: Vec<String>,
    },
    /// Start the MCP 2026-07-28 server (stdio or standalone Streamable HTTP)
    Mcp {
        #[command(subcommand)]
        action: McpCommands,
    },
    /// Manage the always-on background daemon
    Daemon {
        #[command(subcommand)]
        action: DaemonCommands,
    },
    /// View or persist default paths and ports in config.toml
    Config {
        #[command(subcommand)]
        action: ConfigCommands,
    },
    /// Import ~/.secrets and auto-infer providers, hosts, and injection schemes
    Import {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Add a new secret to ~/.secrets (value read from hidden prompt or --stdin, never CLI args)
    Add {
        key: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        inject: Option<String>,
        #[arg(long)]
        desc: Option<String>,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long = "project")]
        projects: Vec<String>,
        #[arg(long)]
        stdin: bool,
    },
    /// Update an existing secret's value (hidden prompt or --stdin)
    Set {
        key: String,
        #[arg(long)]
        stdin: bool,
    },
    /// Rotate a key with optional pre-commit healthcheck and rollback slot
    Rotate {
        key: String,
        #[arg(long)]
        skip_check: bool,
        #[arg(long)]
        stdin: bool,
    },
    /// Roll back a recently rotated secret to its previous value
    Rollback { key: String },
    /// Disable a secret (blocks all agent access until re-enabled)
    Disable { key: String },
    /// Re-enable a disabled secret
    Enable { key: String },
    /// Mark a secret deprecated with an optional replacement key ID
    Deprecate {
        key: String,
        #[arg(long)]
        replaced_by: Option<String>,
    },
    /// Revoke a secret and immediately invalidate active leases referencing it
    Revoke { key: String },
    /// Remove a secret from ~/.secrets and registry.toml
    Rm { key: String },
    /// Edit metadata in registry.toml
    Meta {
        #[command(subcommand)]
        action: MetaCommands,
    },
    /// Manage host, method, path, and exec policies
    Policy {
        #[command(subcommand)]
        action: PolicyCommands,
    },
    /// Manage reusable `exec` profiles
    Profile {
        #[command(subcommand)]
        action: ProfileCommands,
    },
    /// Manage short-lived scoped agent session leases
    Lease {
        #[command(subcommand)]
        action: LeaseCommands,
    },
    /// Emergency killswitch: revoke all active leases & placeholders and lock daemon
    Panic,
    /// Unlock daemon after `panic`
    Unpanic,
    /// Inspect or verify the hash-chained sanitized audit log
    Audit {
        #[arg(long, default_value_t = 30)]
        tail: usize,
        #[arg(long)]
        secret: Option<String>,
        #[arg(long)]
        denied: bool,
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        json: bool,
    },
    /// Check ~/.secrets permissions, missing policies, expiring keys, audit integrity, and harness guardrails
    Doctor {
        /// Print drop-in deny rules for Claude Code / Codex / Cursor harnesses
        #[arg(long)]
        harden_harnesses: bool,
    },
    /// Scan a directory for accidental leaks of any key stored in ~/.secrets
    Scan {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Run a command inside an optional macOS Seatbelt sandbox that blocks direct reads of ~/.secrets
    Sandbox {
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Break-glass human-only reveal via Admin Unix socket (disabled on MCP & agent HTTP API)
    Reveal {
        key: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        clipboard: bool,
    },
    /// Native `git` credential helper (`git config credential.helper 'asec git-credential'`)
    GitCredential { action: String },
}

#[derive(Subcommand, Debug)]
pub enum McpCommands {
    Serve {
        #[arg(long, value_enum, default_value = "stdio")]
        transport: McpTransport,
        #[arg(long, default_value_t = 8767)]
        port: u16,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum McpTransport {
    Stdio,
    Http,
}

#[derive(Args, Debug, Default)]
pub struct DaemonRunArgs {
    /// Run strictly in-memory cloud sidecar mode (zero ~/.secrets, registry, or disk CA writes)
    #[arg(long = "cloud-sidecar")]
    pub cloud_sidecar: bool,
    /// Bind IP address for Agent HTTP and CONNECT MITM listeners (env: AGENT_SECRETS_BIND_ADDR; default: 127.0.0.1)
    #[arg(long = "bind-addr")]
    pub bind_addr: Option<IpAddr>,
    /// Comma-separated Host headers allowed on the Agent TCP listener (env: AGENT_SECRETS_ALLOWED_HOSTS)
    #[arg(long = "allowed-hosts")]
    pub allowed_hosts: Option<String>,
    /// Public hostname/IP advertised in returned base_urls / proxy_urls / mitm_proxy_url (env: AGENT_SECRETS_PUBLIC_HOST)
    #[arg(long = "public-host")]
    pub public_host: Option<String>,
    /// Authenticated TCP bind address for Admin API in --cloud-sidecar mode (env: AGENT_SECRETS_ADMIN_ADDR; default: 127.0.0.1:8768)
    #[arg(long = "admin-addr")]
    pub admin_addr: Option<SocketAddr>,
    /// Host-local Unix domain socket path for Admin API in --cloud-sidecar mode (env: AGENT_SECRETS_ADMIN_SOCK)
    #[arg(long = "admin-sock")]
    pub admin_sock: Option<PathBuf>,
    /// File containing the Admin Bearer token for --admin-addr (alternative to AGENT_SECRETS_ADMIN_TOKEN env var)
    #[arg(long = "admin-token-file")]
    pub admin_token_file: Option<PathBuf>,
    /// Default TTL in seconds for seeded cloud sessions (env: AGENT_SECRETS_DEFAULT_SESSION_TTL; default: 7200)
    #[arg(long = "default-session-ttl")]
    pub default_session_ttl: Option<i64>,
    /// Maximum TTL in seconds for seeded cloud sessions (env: AGENT_SECRETS_MAX_SESSION_TTL; default: 86400)
    #[arg(long = "max-session-ttl")]
    pub max_session_ttl: Option<i64>,
    /// In-memory audit ring capacity in --cloud-sidecar mode (env: AGENT_SECRETS_AUDIT_CAPACITY; default: 4096)
    #[arg(long = "audit-capacity")]
    pub audit_capacity: Option<usize>,
    /// Expired-session reaper interval in seconds in --cloud-sidecar mode (env: AGENT_SECRETS_REAP_INTERVAL_SECS; default: 30)
    #[arg(long = "reap-interval-secs")]
    pub reap_interval_secs: Option<u64>,
    /// Enable live admin debug snapshot endpoint on startup (env: AGENT_SECRETS_DEBUG; default: false)
    #[arg(long = "debug")]
    pub debug: bool,
    /// Print a single JSON readiness line with bound addresses to stdout once listening (env: AGENT_SECRETS_READY_JSON)
    #[arg(long = "ready-json")]
    pub ready_json: bool,
}

#[derive(Subcommand, Debug)]
pub enum DaemonCommands {
    /// Run the daemon in the foreground (used by auto-start, launchd, systemd, and --cloud-sidecar)
    Run(Box<DaemonRunArgs>),
    /// Start the daemon in the background if not already running
    Start,
    /// Stop the running background daemon cleanly
    Stop,
    /// Restart the background daemon
    Restart,
    /// Print live daemon status, ports, PID, and endpoints
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Install a background login service (macOS LaunchAgent or Linux systemd user unit)
    Install,
    /// Remove the installed background login service
    Uninstall,
    /// Print recent lines from the daemon log
    Logs {
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
    },
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommands {
    /// Show resolved paths, ports, and saved config.toml values
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Persist --secrets-file, --http-port, or --proxy-port to config.toml
    Set,
    /// Reset saved config.toml overrides back to built-in defaults
    Reset,
}

#[derive(Subcommand, Debug)]
pub enum MetaCommands {
    /// Open registry.toml in $EDITOR and hot-reload the daemon on exit
    Edit,
}

#[derive(Subcommand, Debug)]
pub enum PolicyCommands {
    /// Add an allowed upstream host (exact or `*.domain.tld`) for a secret
    AllowHost { key: String, host: String },
    /// Update policy fields for a secret
    Set(Box<PolicySetArgs>),
}

#[derive(Args, Debug)]
pub struct PolicySetArgs {
    pub key: String,
    #[arg(long)]
    pub hosts: Option<String>,
    #[arg(long)]
    pub methods: Option<String>,
    #[arg(long)]
    pub paths: Option<String>,
    #[arg(long)]
    pub base_url: Option<String>,
    #[arg(long)]
    pub inject: Option<String>,
    #[arg(long)]
    pub allow_raw_exec: Option<bool>,
    #[arg(long)]
    pub allowed_commands: Option<String>,
    #[arg(long)]
    pub desc: Option<String>,
    #[arg(long)]
    pub tags: Option<String>,
    #[arg(long)]
    pub projects: Option<String>,
    #[arg(long)]
    pub rotation_days: Option<u32>,
}

#[derive(Subcommand, Debug)]
pub enum ProfileCommands {
    List {
        #[arg(long)]
        json: bool,
    },
    Add {
        name: String,
        #[arg(short = 's', long = "secret", required = true)]
        secrets: Vec<String>,
        #[arg(long, value_enum, default_value = "auto")]
        mode: CliExecMode,
        #[arg(long, default_value = "")]
        desc: String,
        #[arg(long)]
        allowed_commands: Option<String>,
    },
    Rm {
        name: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum LeaseCommands {
    Create {
        #[arg(long)]
        caller: String,
        #[arg(long)]
        project: Option<String>,
        #[arg(short = 's', long = "secret")]
        secrets: Vec<String>,
        /// Lease TTL (e.g. `30m`, `2h`, `1d`, or seconds)
        #[arg(long, default_value = "2h")]
        ttl: String,
        #[arg(long)]
        json: bool,
    },
    List {
        #[arg(long)]
        json: bool,
    },
    Revoke {
        id: String,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum CliExecMode {
    Auto,
    Proxy,
    Env,
    File,
    Fd,
}

impl From<CliExecMode> for ExecMode {
    fn from(value: CliExecMode) -> Self {
        match value {
            CliExecMode::Auto => ExecMode::Auto,
            CliExecMode::Proxy => ExecMode::Proxy,
            CliExecMode::Env => ExecMode::Env,
            CliExecMode::File => ExecMode::File,
            CliExecMode::Fd => ExecMode::Fd,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum CliSignAlg {
    HmacSha256,
    HmacSha512,
    JwtHs256,
}

impl From<CliSignAlg> for SignAlgorithm {
    fn from(value: CliSignAlg) -> Self {
        match value {
            CliSignAlg::HmacSha256 => SignAlgorithm::HmacSha256,
            CliSignAlg::HmacSha512 => SignAlgorithm::HmacSha512,
            CliSignAlg::JwtHs256 => SignAlgorithm::JwtHs256,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum CliSignEnc {
    Hex,
    Base64,
    Base64Url,
}

impl From<CliSignEnc> for SignatureEncoding {
    fn from(value: CliSignEnc) -> Self {
        match value {
            CliSignEnc::Hex => SignatureEncoding::Hex,
            CliSignEnc::Base64 => SignatureEncoding::Base64,
            CliSignEnc::Base64Url => SignatureEncoding::Base64Url,
        }
    }
}

pub async fn run_cli() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let overrides = PathOverrides {
        home_dir: cli.home_dir.clone(),
        secrets_file: cli.secrets_file.clone(),
        http_port: cli.http_port,
        mitm_port: cli.mitm_port,
    };
    let paths = DaemonPaths::resolve(&overrides);
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("asec"));

    // Route all tracing output to stderr so stdout stays pure for JSON / MCP stdio.
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .try_init();

    let client = DaemonClient::new(paths.clone(), exe.clone());

    match cli.command {
        Commands::Daemon { action } => handle_daemon(action, &overrides, paths, exe, client).await,
        Commands::Config { action } => handle_config(action, &overrides, &paths, &client).await,
        Commands::Mcp { action } => handle_mcp(action, client).await,
        Commands::List {
            tag,
            project,
            query,
            json,
        } => {
            let items = client
                .list_secrets(&SecretListFilter {
                    tag,
                    project,
                    query,
                })
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("No secrets found. Run `asec import` or `asec add <KEY>`.");
            } else {
                println!(
                    "{:<32} {:<14} {:<10} {:<28} INJECTION",
                    "KEY", "PROVIDER", "STATUS", "ALLOWED HOSTS"
                );
                for m in items {
                    let hosts = if m.binding.allowed_hosts.is_empty() {
                        "(none)".to_string()
                    } else {
                        m.binding.allowed_hosts.join(",")
                    };
                    println!(
                        "{:<32} {:<14} {:<10} {:<28} {:?}",
                        m.id,
                        m.provider,
                        format!("{:?}", m.lifecycle.status).to_lowercase(),
                        hosts,
                        m.binding.injection
                    );
                }
            }
            Ok(())
        }
        Commands::Describe { key, json } => {
            let meta = client.describe_secret(&key).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&meta)?);
            } else {
                println!("ID:            {}", meta.id);
                println!("Provider:      {}", meta.provider);
                println!("Description:   {}", meta.description);
                println!(
                    "Status:        {:?} (v{})",
                    meta.lifecycle.status, meta.lifecycle.version
                );
                println!("Sensitivity:   {:?}", meta.sensitivity);
                println!("Allowed Hosts: {}", meta.binding.allowed_hosts.join(", "));
                println!(
                    "Base URL:      {}",
                    meta.binding.base_url.as_deref().unwrap_or("(none)")
                );
                println!("Injection:     {:?}", meta.binding.injection);
                println!("Raw Exec:      {}", meta.binding.allow_raw_exec);
                if !meta.tags.is_empty() {
                    println!("Tags:          {}", meta.tags.join(", "));
                }
                if let Some(ref hc) = meta.healthcheck {
                    println!("Healthcheck:   {} {}", hc.method, hc.url);
                }
            }
            Ok(())
        }
        Commands::Search { query, json } => {
            let items = client
                .list_secrets(&SecretListFilter {
                    query: Some(query),
                    ..Default::default()
                })
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                for m in items {
                    println!("{} [{}] — {}", m.id, m.provider, m.description);
                }
            }
            Ok(())
        }
        Commands::Http {
            key,
            method,
            url,
            headers,
            query,
            data,
            inject,
            extra,
            timeout,
            json,
        } => {
            let mut hmap = BTreeMap::new();
            for h in headers {
                let (k, v) = h.split_once(':').ok_or_else(|| {
                    anyhow::anyhow!("invalid header '{h}': expected 'Name: Value'")
                })?;
                hmap.insert(k.trim().to_string(), v.trim().to_string());
            }
            let mut qmap = BTreeMap::new();
            for q in query {
                let (k, v) = q
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("invalid query '{q}': expected 'k=v'"))?;
                qmap.insert(k.to_string(), v.to_string());
            }
            let body = match data {
                Some(ref d) if d == "-" => {
                    let mut buf = String::new();
                    io::stdin().read_to_string(&mut buf)?;
                    Some(buf)
                }
                Some(ref d) if d.starts_with('@') => Some(std::fs::read_to_string(&d[1..])?),
                other => other,
            };
            let inject_override = match inject {
                Some(ref s) => Some(InjectionSpec::parse_compact(s)?),
                None => None,
            };
            let mut extra_secrets = Vec::new();
            for e in extra {
                if let Some((sid, spec_str)) = e.split_once('=') {
                    extra_secrets.push(ExtraSecretBinding {
                        secret_id: sid.to_string(),
                        inject: Some(InjectionSpec::parse_compact(spec_str)?),
                    });
                } else {
                    extra_secrets.push(ExtraSecretBinding {
                        secret_id: e,
                        inject: None,
                    });
                }
            }

            let resp = client
                .http_request(&BrokerHttpRequest {
                    secret_id: key,
                    extra_secrets,
                    method,
                    url,
                    headers: hmap,
                    query: qmap,
                    body,
                    inject_override,
                    timeout_secs: timeout,
                })
                .await?;

            if let Some(ref w) = resp.warning {
                eprintln!("warning: {w}");
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                print!("{}", resp.body);
                if !resp.body.ends_with('\n') {
                    println!();
                }
                if resp.scrubbed_count > 0 {
                    eprintln!(
                        "[asec] scrubbed {} secret occurrence(s)",
                        resp.scrubbed_count
                    );
                }
            }
            if resp.status >= 400 {
                std::process::exit(1);
            }
            Ok(())
        }
        Commands::Exec {
            secrets,
            profile,
            mode,
            timeout,
            command,
        } => {
            let resp = client
                .exec(&ExecRequest {
                    secrets,
                    profile,
                    env_map: BTreeMap::new(),
                    mode: mode.into(),
                    command,
                    cwd: std::env::current_dir()
                        .ok()
                        .map(|p| p.to_string_lossy().into_owned()),
                    stdin: None,
                    timeout_secs: timeout,
                })
                .await?;

            for w in &resp.warnings {
                eprintln!("warning: {w}");
            }
            io::stdout().write_all(resp.stdout.as_bytes())?;
            io::stderr().write_all(resp.stderr.as_bytes())?;
            if resp.exit_code != 0 {
                std::process::exit(resp.exit_code);
            }
            Ok(())
        }
        Commands::Render {
            input,
            as_env,
            command,
        } => {
            let cwd = std::env::current_dir().ok();
            let resolved_input = if input.is_relative() {
                cwd.as_ref().map(|d| d.join(&input)).unwrap_or(input)
            } else {
                input
            };
            let resp = client
                .render(&RenderExecRequest {
                    template_path: resolved_input.to_string_lossy().into_owned(),
                    as_env,
                    command,
                    cwd: cwd.map(|p| p.to_string_lossy().into_owned()),
                    stdin: None,
                    timeout_secs: None,
                })
                .await?;
            for w in &resp.warnings {
                eprintln!("warning: {w}");
            }
            io::stdout().write_all(resp.stdout.as_bytes())?;
            io::stderr().write_all(resp.stderr.as_bytes())?;
            if resp.exit_code != 0 {
                std::process::exit(resp.exit_code);
            }
            Ok(())
        }
        Commands::Sign {
            key,
            alg,
            enc,
            data,
            json,
        } => {
            let payload = match data {
                Some(d) => d,
                None => {
                    let mut buf = String::new();
                    io::stdin().read_to_string(&mut buf)?;
                    buf
                }
            };
            let out = client.sign(&key, alg.into(), enc.into(), &payload).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("{}", out.signature);
            }
            Ok(())
        }
        Commands::Check { key, all, json } => {
            let target = if all { None } else { key.as_deref() };
            let results = client.check(target).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else if results.is_empty() {
                println!("No secrets with configured healthchecks.");
            } else {
                for r in &results {
                    let mark = if r.valid { "OK  " } else { "FAIL" };
                    println!(
                        "[{mark}] {:<30} {} ({}ms)",
                        r.secret_id, r.detail, r.latency_ms
                    );
                }
            }
            if results.iter().any(|r| r.configured && !r.valid) {
                std::process::exit(1);
            }
            Ok(())
        }
        Commands::Env { secrets } => {
            let minted = client.mint_placeholders(&secrets).await?;
            for (k, ph) in &minted.placeholders {
                println!("export {k}=\"{ph}\"");
            }
            for (k, url) in &minted.base_urls {
                println!("export {k}=\"{url}\"");
            }
            println!("export HTTPS_PROXY=\"{}\"", minted.mitm_proxy_url);
            println!("export HTTP_PROXY=\"{}\"", minted.mitm_proxy_url);
            println!("export SSL_CERT_FILE=\"{}\"", minted.ca_bundle_path);
            println!("export REQUESTS_CA_BUNDLE=\"{}\"", minted.ca_bundle_path);
            println!("export NODE_EXTRA_CA_CERTS=\"{}\"", minted.ca_bundle_path);
            Ok(())
        }
        Commands::Import { dry_run, json } => {
            let resp = client.admin_import(dry_run).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!(
                    "Found {} key(s) in {}; {} newly inferred{}.",
                    resp.total_in_file,
                    paths.secrets_file.display(),
                    resp.newly_inferred.len(),
                    if dry_run { " (dry run)" } else { "" }
                );
                for m in resp.newly_inferred {
                    println!(
                        "  + {:<30} provider={:<14} hosts={}",
                        m.id,
                        m.provider,
                        m.binding.allowed_hosts.join(",")
                    );
                }
            }
            Ok(())
        }
        Commands::Add {
            key,
            host,
            inject,
            desc,
            tags,
            projects,
            stdin,
        } => {
            let value = read_secret_input(&key, stdin)?;
            let parsed_inject = match inject {
                Some(ref s) => Some(InjectionSpec::parse_compact(s)?),
                None => None,
            };
            let meta = client
                .admin_upsert_secret(&UpsertSecretRequest {
                    id: key,
                    value,
                    host,
                    inject: parsed_inject,
                    description: desc,
                    tags,
                    projects,
                })
                .await?;
            println!(
                "Saved {} (provider={}, hosts={})",
                meta.id,
                meta.provider,
                meta.binding.allowed_hosts.join(",")
            );
            Ok(())
        }
        Commands::Set { key, stdin } => {
            let value = read_secret_input(&key, stdin)?;
            let meta = client
                .admin_upsert_secret(&UpsertSecretRequest {
                    id: key,
                    value,
                    host: None,
                    inject: None,
                    description: None,
                    tags: vec![],
                    projects: vec![],
                })
                .await?;
            println!("Updated {}", meta.id);
            Ok(())
        }
        Commands::Rotate {
            key,
            skip_check,
            stdin,
        } => {
            let new_value = read_secret_input(&key, stdin)?;
            let res = client
                .admin_rotate_secret(
                    &key,
                    &RotateSecretRequest {
                        new_value,
                        skip_check,
                    },
                )
                .await?;
            println!(
                "Rotated {} -> v{} (healthcheck_ran={}, rollback_available={})",
                res.id, res.version, res.healthcheck_ran, res.rollback_available
            );
            Ok(())
        }
        Commands::Rollback { key } => {
            let _ = client.admin_rollback_secret(&key).await?;
            println!("Rolled back {key} to previous value.");
            Ok(())
        }
        Commands::Disable { key } => {
            let _ = client
                .admin_set_status(&key, SecretStatus::Disabled, None)
                .await?;
            println!("Disabled {key}.");
            Ok(())
        }
        Commands::Enable { key } => {
            let _ = client
                .admin_set_status(&key, SecretStatus::Active, None)
                .await?;
            println!("Enabled {key}.");
            Ok(())
        }
        Commands::Deprecate { key, replaced_by } => {
            let _ = client
                .admin_set_status(&key, SecretStatus::Deprecated, replaced_by.clone())
                .await?;
            println!("Deprecated {key} (replaced_by={:?}).", replaced_by);
            Ok(())
        }
        Commands::Revoke { key } => {
            let _ = client
                .admin_set_status(&key, SecretStatus::Revoked, None)
                .await?;
            println!("Revoked {key} and invalidated leases referencing it.");
            Ok(())
        }
        Commands::Rm { key } => {
            let _ = client.admin_delete_secret(&key).await?;
            println!("Removed {key}.");
            Ok(())
        }
        Commands::Meta { action } => match action {
            MetaCommands::Edit => {
                let _ = client.ensure_started().await?;
                let editor = std::env::var("EDITOR").unwrap_or_else(|_| "vi".into());
                let status = Command::new(editor).arg(&paths.registry_file).status()?;
                if !status.success() {
                    anyhow::bail!("editor exited with status {:?}", status.code());
                }
                let _ = client.admin_reload().await?;
                println!("Reloaded {}", paths.registry_file.display());
                Ok(())
            }
        },
        Commands::Policy { action } => match action {
            PolicyCommands::AllowHost { key, host } => {
                let meta = client
                    .admin_update_policy(
                        &key,
                        &UpdatePolicyRequest {
                            add_hosts: vec![host],
                            ..Default::default()
                        },
                    )
                    .await?;
                println!(
                    "Updated {} allowed_hosts: {}",
                    meta.id,
                    meta.binding.allowed_hosts.join(", ")
                );
                Ok(())
            }
            PolicyCommands::Set(a) => {
                let a = *a;
                let inject = match a.inject {
                    Some(ref s) => Some(InjectionSpec::parse_compact(s)?),
                    None => None,
                };
                let meta = client
                    .admin_update_policy(
                        &a.key,
                        &UpdatePolicyRequest {
                            allowed_hosts: a.hosts.map(split_csv),
                            allowed_methods: a.methods.map(split_csv),
                            allowed_paths: a.paths.map(split_csv),
                            base_url: a.base_url,
                            injection: inject,
                            allow_raw_exec: a.allow_raw_exec,
                            allowed_commands: a.allowed_commands.map(split_csv),
                            description: a.desc,
                            tags: a.tags.map(split_csv),
                            projects: a.projects.map(split_csv),
                            rotation_interval_days: a.rotation_days,
                            ..Default::default()
                        },
                    )
                    .await?;
                println!("{}", serde_json::to_string_pretty(&meta)?);
                Ok(())
            }
        },
        Commands::Profile { action } => match action {
            ProfileCommands::List { json } => {
                let list = client.list_profiles().await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else if list.is_empty() {
                    println!("No profiles configured.");
                } else {
                    for p in list {
                        println!(
                            "{:<20} mode={:?} secrets=[{}] {}",
                            p.name,
                            p.mode,
                            p.secrets.join(","),
                            p.description
                        );
                    }
                }
                Ok(())
            }
            ProfileCommands::Add {
                name,
                secrets,
                mode,
                desc,
                allowed_commands,
            } => {
                let prof = ExecProfile {
                    name,
                    description: desc,
                    secrets,
                    mode: mode.into(),
                    env_map: BTreeMap::new(),
                    allowed_commands: allowed_commands.map(split_csv).unwrap_or_default(),
                };
                let saved = client.admin_upsert_profile(&prof).await?;
                println!("Saved profile '{}'", saved.name);
                Ok(())
            }
            ProfileCommands::Rm { name } => {
                let _ = client.admin_delete_profile(&name).await?;
                println!("Removed profile '{name}'.");
                Ok(())
            }
        },
        Commands::Lease { action } => match action {
            LeaseCommands::Create {
                caller,
                project,
                secrets,
                ttl,
                json,
            } => {
                let ttl_secs = parse_ttl_secs(&ttl)?;
                let res = client
                    .admin_create_lease(&CreateLeaseRequest {
                        caller,
                        project,
                        secrets,
                        allowed_modes: vec![],
                        ttl_secs,
                    })
                    .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!("Lease ID:  {}", res.lease.id);
                    println!("Expires:   {}", res.lease.expires_at.to_rfc3339());
                    println!("Token:     {}", res.token);
                    println!(
                        "\nExport in agent shell:\n  export AGENT_SECRETS_TOKEN=\"{}\"",
                        res.token
                    );
                }
                Ok(())
            }
            LeaseCommands::List { json } => {
                let list = client.admin_list_leases().await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else if list.is_empty() {
                    println!("No leases.");
                } else {
                    for l in list {
                        println!(
                            "{} caller={:<14} active={:<5} expires={} secrets=[{}]",
                            l.id,
                            l.caller,
                            l.active,
                            l.expires_at.to_rfc3339(),
                            if l.secrets.is_empty() {
                                "*".into()
                            } else {
                                l.secrets.join(",")
                            }
                        );
                    }
                }
                Ok(())
            }
            LeaseCommands::Revoke { id } => {
                let _ = client.admin_revoke_lease(&id).await?;
                println!("Revoked lease {id}.");
                Ok(())
            }
        },
        Commands::Panic => {
            let res = client.admin_panic().await?;
            println!("PANIC activated: {}", res);
            Ok(())
        }
        Commands::Unpanic => {
            let _ = client.admin_unpanic().await?;
            println!("Daemon unlocked.");
            Ok(())
        }
        Commands::Audit {
            tail,
            secret,
            denied,
            verify,
            json,
        } => {
            if verify {
                let check = client.admin_verify_audit().await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&check)?);
                } else {
                    println!(
                        "Audit chain: {} ({})",
                        if check.valid { "VALID" } else { "INVALID" },
                        check.detail
                    );
                }
                if !check.valid {
                    std::process::exit(1);
                }
                return Ok(());
            }
            let entries = client.audit(tail, secret.as_deref(), denied).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else if entries.is_empty() {
                println!("No audit entries found.");
            } else {
                for e in entries {
                    println!(
                        "#{} {} {:?} {:<13} secret={:<24} host={:<22} {}",
                        e.seq,
                        e.timestamp.format("%Y-%m-%d %H:%M:%S"),
                        e.decision,
                        e.action,
                        e.secret_id.as_deref().unwrap_or("-"),
                        e.target_host.as_deref().unwrap_or("-"),
                        e.reason
                    );
                }
            }
            Ok(())
        }
        Commands::Doctor { harden_harnesses } => {
            run_doctor(&paths, &client, harden_harnesses).await
        }
        Commands::Scan { path, json } => {
            let store = SecretStore::load(&paths.secrets_file)?;
            let scrubber = Scrubber::from_secrets(&store.all_for_scrubbing());
            let findings = scrubber.scan_directory(&path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&findings)?);
            } else if findings.is_empty() {
                println!(
                    "Clean: no registered secrets found under {}.",
                    path.display()
                );
            } else {
                for f in &findings {
                    println!(
                        "LEAK {}:{} matches {} ({})",
                        f.path, f.line, f.secret_id, f.variant
                    );
                }
            }
            if !findings.is_empty() {
                std::process::exit(1);
            }
            Ok(())
        }
        Commands::Sandbox { command } => run_sandbox(&paths, &command),
        Commands::Reveal {
            key,
            confirm,
            clipboard,
        } => {
            if !confirm {
                anyhow::bail!("pass --confirm to break-glass reveal a raw secret");
            }
            let res = client.admin_reveal(&key).await?;
            if clipboard {
                copy_to_clipboard(&res.value)?;
                println!("Copied {key} to clipboard (recorded in audit log).");
            } else {
                println!("{}", res.value);
            }
            Ok(())
        }
        Commands::GitCredential { action } => handle_git_credential(&action, &client).await,
    }
}

async fn handle_config(
    action: ConfigCommands,
    overrides: &PathOverrides,
    paths: &DaemonPaths,
    client: &DaemonClient,
) -> anyhow::Result<()> {
    match action {
        ConfigCommands::Show { json } => {
            let saved = DaemonConfig::load(&paths.config_file)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "config_file": paths.config_file,
                        "home_dir": paths.home_dir,
                        "secrets_file": paths.secrets_file,
                        "registry_file": paths.registry_file,
                        "http_port": paths.http_port,
                        "mitm_port": paths.mitm_port,
                        "saved_config": saved,
                    }))?
                );
            } else {
                println!("Config file:  {}", paths.config_file.display());
                println!("Home dir:     {}", paths.home_dir.display());
                println!("Secrets file: {}", paths.secrets_file.display());
                println!("Registry:     {}", paths.registry_file.display());
                println!("HTTP port:    {}", paths.http_port);
                println!("MITM port:    {}", paths.mitm_port);
            }
            Ok(())
        }
        ConfigCommands::Set => {
            if overrides.secrets_file.is_none()
                && overrides.http_port.is_none()
                && overrides.mitm_port.is_none()
            {
                anyhow::bail!(
                    "pass at least one setting to persist: --secrets-file <PATH>, --http-port <PORT>, or --proxy-port <PORT>"
                );
            }
            paths.ensure_dirs()?;
            let mut cfg = DaemonConfig::load(&paths.config_file)?;
            if let Some(ref sf) = overrides.secrets_file {
                let raw = sf.to_string_lossy();
                let stored = if raw == "~" || raw.starts_with("~/") || sf.is_absolute() {
                    raw.into_owned()
                } else {
                    std::env::current_dir()?
                        .join(sf)
                        .to_string_lossy()
                        .into_owned()
                };
                cfg.secrets_file = Some(stored);
            }
            if let Some(p) = overrides.http_port {
                cfg.http_port = Some(p);
            }
            if let Some(p) = overrides.mitm_port {
                cfg.mitm_port = Some(p);
            }
            cfg.save(&paths.config_file)?;

            // Stop any running daemon so the next command picks up the updated config immediately.
            let was_running = client
                .clone()
                .with_auto_start(false)
                .admin_shutdown()
                .await
                .is_ok();
            println!("Saved configuration to {}", paths.config_file.display());
            if was_running {
                println!(
                    "Stopped running daemon so updated settings take effect automatically on next command."
                );
            }
            Ok(())
        }
        ConfigCommands::Reset => {
            if paths.config_file.exists() {
                std::fs::remove_file(&paths.config_file)?;
                let _ = client.clone().with_auto_start(false).admin_shutdown().await;
                println!(
                    "Removed {} (restored defaults).",
                    paths.config_file.display()
                );
            } else {
                println!("No config.toml present; already using defaults.");
            }
            Ok(())
        }
    }
}

async fn handle_daemon(
    action: DaemonCommands,
    overrides: &PathOverrides,
    paths: DaemonPaths,
    exe: PathBuf,
    client: DaemonClient,
) -> anyhow::Result<()> {
    match action {
        DaemonCommands::Run(run_args) => {
            let run_args = *run_args;
            let cloud_sidecar = run_args.cloud_sidecar || env_bool("AGENT_SECRETS_CLOUD_SIDECAR");
            if cloud_sidecar {
                let cfg = resolve_sidecar_config(&run_args, overrides)?;
                let state = DaemonState::in_memory(&cfg)?;
                let running = start_cloud_sidecar(state, &cfg).await?;

                let ready_json = run_args.ready_json || env_bool("AGENT_SECRETS_READY_JSON");
                if ready_json {
                    let line = serde_json::json!({
                        "status": "ready",
                        "mode": "cloud_sidecar",
                        "pid": std::process::id(),
                        "http_addr": running.http_addr.to_string(),
                        "mitm_addr": running.mitm_addr.to_string(),
                        "admin_addr": running.admin_addr.map(|a| a.to_string()),
                        "admin_sock": running.admin_sock.as_ref().map(|p| p.display().to_string()),
                    });
                    println!("{line}");
                    let _ = io::stdout().flush();
                }

                let shutdown = running.state.shutdown.clone();
                spawn_shutdown_signal_handler(shutdown);
                running.wait().await;
                return Ok(());
            }

            let state = DaemonState::load(paths)?;
            let running = start_daemon(state).await?;
            let shutdown = running.state.shutdown.clone();
            spawn_shutdown_signal_handler(shutdown);
            running.wait().await;
            Ok(())
        }
        DaemonCommands::Start => {
            let h = client.ensure_started().await?;
            println!(
                "Daemon running (pid={}, http={}, mitm={}, mcp={})",
                h.pid, h.http_addr, h.mitm_addr, h.mcp_endpoint
            );
            Ok(())
        }
        DaemonCommands::Stop => {
            let no_start = client.with_auto_start(false);
            match no_start.admin_shutdown().await {
                Ok(_) => println!("Daemon stopped."),
                Err(_) => println!("Daemon is not running."),
            }
            Ok(())
        }
        DaemonCommands::Restart => {
            let _ = client.clone().with_auto_start(false).admin_shutdown().await;
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            let h = client.ensure_started().await?;
            println!("Daemon restarted (pid={}, http={})", h.pid, h.http_addr);
            Ok(())
        }
        DaemonCommands::Status { json } => {
            let no_start = client.with_auto_start(false);
            match no_start.health().await {
                Ok(h) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&h)?);
                    } else {
                        println!("Status:       running (v{})", h.version);
                        println!("PID:          {}", h.pid);
                        println!("Secrets:      {}", h.secrets_count);
                        println!("Panic locked: {}", h.panic_locked);
                        println!("HTTP API:     http://{}", h.http_addr);
                        println!("MITM Proxy:   http://{}", h.mitm_addr);
                        println!("MCP (HTTP):   {}", h.mcp_endpoint);
                        println!("CA Bundle:    {}", h.ca_bundle_path);
                    }
                    Ok(())
                }
                Err(_) => {
                    if json {
                        println!("{{\"status\":\"stopped\"}}");
                    } else {
                        println!("Status: stopped (will auto-start automatically on next command)");
                    }
                    Ok(())
                }
            }
        }
        DaemonCommands::Install => {
            let installed = install_background_service(&paths, &exe)?;
            println!(
                "Installed {} at {}",
                installed.manager,
                installed.path.display()
            );
            Ok(())
        }
        DaemonCommands::Uninstall => {
            if let Some(manager) = uninstall_background_service()? {
                println!("Removed {manager}.");
            } else {
                println!("No background service installed.");
            }
            Ok(())
        }
        DaemonCommands::Logs { lines } => {
            if !paths.log_file.exists() {
                println!("No daemon log at {}", paths.log_file.display());
                return Ok(());
            }
            let content = std::fs::read_to_string(&paths.log_file)?;
            let all: Vec<&str> = content.lines().collect();
            let start = all.len().saturating_sub(lines);
            for line in &all[start..] {
                println!("{line}");
            }
            Ok(())
        }
    }
}

async fn standalone_mcp_tcp_guard(
    State(client): State<DaemonClient>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if let Err((status, msg)) = check_loopback_and_origin(req.headers()) {
        return (status, axum::Json(ApiErrorBody { error: msg })).into_response();
    }
    let Some(token) = extract_bearer(req.headers()) else {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(ApiErrorBody {
                error: "missing Bearer token (use lease token or ~/.agent-secrets/agent.token)"
                    .into(),
            }),
        )
            .into_response();
    };
    match client.verify_token(&token).await {
        Ok(true) => next.run(req).await,
        _ => (
            StatusCode::UNAUTHORIZED,
            axum::Json(ApiErrorBody {
                error: "invalid or expired bearer token".into(),
            }),
        )
            .into_response(),
    }
}

async fn handle_mcp(action: McpCommands, client: DaemonClient) -> anyhow::Result<()> {
    match action {
        McpCommands::Serve { transport, port } => {
            // Auto-start daemon immediately so MCP calls never stall on first tool invocation.
            let _ = client.ensure_started().await?;
            let guard_client = client.clone().with_caller("mcp-http-guard");
            let backend = Arc::new(client.with_caller("mcp"));
            match transport {
                McpTransport::Stdio => serve_stdio(backend).await,
                McpTransport::Http => {
                    let shutdown = CancellationToken::new();
                    let svc = build_streamable_http_service(backend, shutdown.clone());
                    let app = axum::Router::new().nest_service("/mcp", svc).layer(
                        middleware::from_fn_with_state(guard_client, standalone_mcp_tcp_guard),
                    );
                    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
                    let addr = listener.local_addr()?;
                    eprintln!(
                        "agent-secrets MCP 2026-07-28 Streamable HTTP listening at http://{addr}/mcp (Bearer token required)"
                    );
                    axum::serve(listener, app).await?;
                    Ok(())
                }
            }
        }
    }
}

async fn run_doctor(
    paths: &DaemonPaths,
    client: &DaemonClient,
    harden_harnesses: bool,
) -> anyhow::Result<()> {
    let store = SecretStore::load(&paths.secrets_file)?;
    let perms_ok = store.file_permissions_ok()?;
    println!(
        "[{}] Secrets file ({}, {} keys, mode 0600={})",
        if perms_ok { "OK  " } else { "WARN" },
        paths.secrets_file.display(),
        store.len(),
        perms_ok
    );

    let health = client.ensure_started().await?;
    println!(
        "[OK  ] Daemon healthy (pid={}, http={}, mitm={}, mcp={})",
        health.pid, health.http_addr, health.mitm_addr, health.mcp_endpoint
    );

    let audit = client.admin_verify_audit().await?;
    println!(
        "[{}] Audit hash chain ({})",
        if audit.valid { "OK  " } else { "FAIL" },
        audit.detail
    );

    let secrets = client.list_secrets(&SecretListFilter::default()).await?;
    let missing_hosts: Vec<&str> = secrets
        .iter()
        .filter(|m| {
            m.binding.allowed_hosts.is_empty() && m.provider != "database" && m.provider != "aws"
        })
        .map(|m| m.id.as_str())
        .collect();
    if missing_hosts.is_empty() {
        println!("[OK  ] All HTTP secrets have explicit allowed_hosts policies");
    } else {
        println!(
            "[WARN] {} secret(s) have no allowed_hosts yet: {}",
            missing_hosts.len(),
            missing_hosts.join(", ")
        );
    }

    let expiring: Vec<&str> = secrets
        .iter()
        .filter(|m| m.is_expired() || m.is_expiring_within(14))
        .map(|m| m.id.as_str())
        .collect();
    if !expiring.is_empty() {
        println!("[WARN] Expiring/expired secrets: {}", expiring.join(", "));
    }

    if harden_harnesses {
        let secrets_display = tilde_display(&paths.secrets_file);
        let secrets_filename = paths
            .secrets_file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(".secrets");
        let claude_settings = serde_json::json!({
            "permissions": {
                "deny": [
                    format!("Read({secrets_display})"),
                    format!("Bash(cat *{secrets_display}*)"),
                    format!("Bash(source *{secrets_display}*)"),
                    "Bash(asec reveal *)"
                ]
            }
        });
        println!("\n--- Recommended Harness Guardrails ---");
        println!("1. Claude Code (~/.claude/settings.json):");
        println!("{}", serde_json::to_string_pretty(&claude_settings)?);
        println!("\n2. OpenAI Codex CLI (~/.codex/config.toml):");
        println!(
            r#"[mcp_servers.agent-secrets]
command = "asec"
args = ["mcp", "serve"]

# Keep Codex sandbox enabled (read-only/workspace-write) so {secrets_display} is outside workspace roots."#
        );
        println!("\n3. Cursor (~/.cursor/mcp.json + workspace .cursorignore):");
        println!(
            r#"{{
  "mcpServers": {{
    "agent-secrets": {{
      "command": "asec",
      "args": ["mcp", "serve"]
    }}
  }}
}}
# Also add `.env*` and `**/{secrets_filename}` to your `.cursorignore`."#
        );
        println!(
            "\n4. Streamable HTTP MCP (always-on daemon): {}\n   Header: Authorization: Bearer $(cat {})",
            health.mcp_endpoint,
            paths.agent_token_file.display()
        );
    }

    Ok(())
}

fn run_sandbox(paths: &DaemonPaths, command: &[String]) -> anyhow::Result<()> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (paths, command);
        anyhow::bail!(
            "`asec sandbox` uses macOS Seatbelt (sandbox-exec) and is only supported on macOS"
        );
    }

    #[cfg(target_os = "macos")]
    {
        let secrets_canonical = std::fs::canonicalize(&paths.secrets_file)
            .unwrap_or_else(|_| paths.secrets_file.clone());
        let profile = format!(
            "(version 1)\n(allow default)\n(deny file-read* (literal \"{}\"))\n",
            secrets_canonical.display()
        );
        let status = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(profile)
            .args(command)
            .status()?;
        let code = status.code().unwrap_or(1);
        if code != 0 {
            std::process::exit(code);
        }
        Ok(())
    }
}

async fn handle_git_credential(action: &str, client: &DaemonClient) -> anyhow::Result<()> {
    if action != "get" {
        return Ok(());
    }
    let stdin = io::stdin();
    let mut host = String::new();
    for line in stdin.lock().lines().map_while(Result::ok) {
        if line.is_empty() {
            break;
        }
        if let Some(h) = line.strip_prefix("host=") {
            host = h.trim().to_string();
        }
    }
    if host.is_empty() {
        return Ok(());
    }
    let resp = client.admin_git_credential(&host).await?;
    if resp.found
        && let (Some(username), Some(password)) = (resp.username, resp.password)
    {
        println!("username={username}");
        println!("password={password}");
    }
    Ok(())
}

fn read_secret_input(key: &str, from_stdin: bool) -> anyhow::Result<String> {
    if from_stdin || !is_stdin_tty() {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        let trimmed = buf.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.is_empty() {
            anyhow::bail!("empty secret value received on stdin");
        }
        return Ok(trimmed);
    }

    eprint!("Enter value for {key} (input hidden): ");
    io::stderr().flush()?;
    let val = read_password_tty()?;
    eprintln!();
    if val.is_empty() {
        anyhow::bail!("empty secret value");
    }
    Ok(val)
}

fn is_stdin_tty() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

fn read_password_tty() -> io::Result<String> {
    let fd = libc::STDIN_FILENO;
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut muted = orig;
    muted.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &muted) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut line = String::new();
    let res = io::stdin().read_line(&mut line);
    let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &orig) };
    res?;
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn copy_to_clipboard(value: &str) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("pbcopy").stdin(Stdio::piped()).spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(value.as_bytes())?;
        }
        let status = child.wait()?;
        if !status.success() {
            anyhow::bail!("pbcopy failed");
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let mut candidates: Vec<(&str, &[&str])> = Vec::new();
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            candidates.push(("wl-copy", &[]));
        }
        candidates.push(("xclip", &["-selection", "clipboard"]));
        candidates.push(("xsel", &["--clipboard", "--input"]));
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            candidates.push(("wl-copy", &[]));
        }

        let mut last_err: Option<String> = None;
        for (bin, args) in candidates {
            match Command::new(bin).args(args).stdin(Stdio::piped()).spawn() {
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        stdin.write_all(value.as_bytes())?;
                    }
                    let status = child.wait()?;
                    if status.success() {
                        return Ok(());
                    }
                    last_err = Some(format!("{bin} exited with status {:?}", status.code()));
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    last_err = Some(format!("{bin}: {err}"));
                }
            }
        }
        anyhow::bail!(
            "no working Linux clipboard utility found (tried wl-copy, xclip, xsel){}",
            last_err
                .map(|e| format!("; last error: {e}"))
                .unwrap_or_default()
        );
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = value;
        anyhow::bail!(
            "--clipboard is currently supported on macOS (pbcopy) and Linux (wl-copy/xclip/xsel)"
        );
    }
}

fn split_csv(s: String) -> Vec<String> {
    s.split(',')
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

fn env_bool(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn spawn_shutdown_signal_handler(shutdown: CancellationToken) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        shutdown.cancel();
    });
}

fn resolve_sidecar_config(
    args: &DaemonRunArgs,
    overrides: &PathOverrides,
) -> anyhow::Result<SidecarConfig> {
    let bind_addr = match args.bind_addr {
        Some(ip) => ip,
        None => match std::env::var("AGENT_SECRETS_BIND_ADDR").ok() {
            Some(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<IpAddr>()
                .map_err(|e| anyhow::anyhow!("invalid AGENT_SECRETS_BIND_ADDR '{raw}': {e}"))?,
            _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
        },
    };

    let http_port = overrides
        .http_port
        .or_else(|| {
            std::env::var("AGENT_SECRETS_PORT")
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
        })
        .unwrap_or(8765);

    let mitm_port = overrides
        .mitm_port
        .or_else(|| {
            std::env::var("AGENT_SECRETS_PROXY_PORT")
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
        })
        .unwrap_or(8766);

    let allowed_gateway_hosts = args
        .allowed_hosts
        .clone()
        .or_else(|| std::env::var("AGENT_SECRETS_ALLOWED_HOSTS").ok())
        .map(split_csv)
        .filter(|hosts| !hosts.is_empty())
        .unwrap_or_else(default_allowed_gateway_hosts);

    let public_proxy_host = args.public_host.clone().or_else(|| {
        std::env::var("AGENT_SECRETS_PUBLIC_HOST")
            .ok()
            .filter(|s| !s.trim().is_empty())
    });

    let admin_sock = args.admin_sock.clone().or_else(|| {
        std::env::var_os("AGENT_SECRETS_ADMIN_SOCK")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    let admin_addr = match args.admin_addr {
        Some(addr) => Some(addr),
        None => match std::env::var("AGENT_SECRETS_ADMIN_ADDR").ok() {
            Some(raw) if !raw.trim().is_empty() => {
                Some(raw.trim().parse::<SocketAddr>().map_err(|e| {
                    anyhow::anyhow!("invalid AGENT_SECRETS_ADMIN_ADDR '{raw}': {e}")
                })?)
            }
            _ => None,
        },
    };

    if admin_sock.is_some() && admin_addr.is_some() {
        anyhow::bail!("specify either --admin-sock or --admin-addr, not both");
    }

    let admin_listener = if let Some(sock) = admin_sock {
        AdminListenerConfig::Uds(sock)
    } else {
        let bind = admin_addr.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8768)));
        let token_file = args.admin_token_file.clone().or_else(|| {
            std::env::var_os("AGENT_SECRETS_ADMIN_TOKEN_FILE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        let raw_token = if let Some(path) = token_file {
            std::fs::read_to_string(&path)
                .map_err(|e| {
                    anyhow::anyhow!("failed reading admin token file {}: {e}", path.display())
                })?
                .trim()
                .to_string()
        } else {
            std::env::var("AGENT_SECRETS_ADMIN_TOKEN")
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        if raw_token.is_empty() {
            anyhow::bail!(
                "--cloud-sidecar with TCP admin listener requires AGENT_SECRETS_ADMIN_TOKEN or --admin-token-file (or use --admin-sock for host-local UDS)"
            );
        }
        AdminListenerConfig::Tcp {
            bind_addr: bind,
            bearer_token: SecretString::from(raw_token),
        }
    };

    let default_session_ttl_secs = args
        .default_session_ttl
        .or_else(|| {
            std::env::var("AGENT_SECRETS_DEFAULT_SESSION_TTL")
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
        })
        .unwrap_or(DEFAULT_SESSION_TTL_SECS);

    let max_session_ttl_secs = args
        .max_session_ttl
        .or_else(|| {
            std::env::var("AGENT_SECRETS_MAX_SESSION_TTL")
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
        })
        .unwrap_or(DEFAULT_MAX_SESSION_TTL_SECS);

    let audit_ring_capacity = args
        .audit_capacity
        .or_else(|| {
            std::env::var("AGENT_SECRETS_AUDIT_CAPACITY")
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
        })
        .unwrap_or(secrets_audit::DEFAULT_IN_MEMORY_CAPACITY);

    let session_reap_interval_secs = args
        .reap_interval_secs
        .or_else(|| {
            std::env::var("AGENT_SECRETS_REAP_INTERVAL_SECS")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
        })
        .unwrap_or(DEFAULT_SESSION_REAP_INTERVAL_SECS);

    let debug_enabled = args.debug || env_bool("AGENT_SECRETS_DEBUG");

    let cfg = SidecarConfig {
        bind_addr,
        http_port,
        mitm_port,
        admin_listener,
        allowed_gateway_hosts,
        public_proxy_host,
        default_session_ttl_secs,
        max_session_ttl_secs,
        audit_ring_capacity,
        audit_stream_capacity: DEFAULT_AUDIT_STREAM_CAPACITY,
        session_reap_interval_secs,
        debug_enabled,
        upstream_extra_ca_pem: None,
    };
    cfg.validate().map_err(|e| anyhow::anyhow!(e))?;
    Ok(cfg)
}

pub fn parse_ttl_secs(raw: &str) -> anyhow::Result<i64> {
    let s = raw.trim();
    if let Some(n) = s.strip_suffix('s') {
        return Ok(n.parse::<i64>()?);
    }
    if let Some(n) = s.strip_suffix('m') {
        return Ok(n.parse::<i64>()? * 60);
    }
    if let Some(n) = s.strip_suffix('h') {
        return Ok(n.parse::<i64>()? * 3600);
    }
    if let Some(n) = s.strip_suffix('d') {
        return Ok(n.parse::<i64>()? * 86400);
    }
    Ok(s.parse::<i64>()?)
}

pub fn config_path_display(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn should_have_valid_clap_cli_definition_without_flag_collisions() {
        Cli::command().debug_assert();
    }
}
