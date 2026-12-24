use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use secrecy::{ExposeSecret, SecretString};
use secrets_audit::AuditEntry;
use secrets_policy::{host_matches_allowlist, strip_port};
use secrets_registry::{AccessMode, InjectionSpec, SecretMeta, infer_secret_meta};
use secrets_store::validate_key_name;
use serde::{Deserialize, Serialize};
use url::Url;

pub const DEFAULT_ALLOWED_GATEWAY_HOSTS: &[&str] = &["127.0.0.1", "localhost", "::1"];
pub const DEFAULT_SESSION_TTL_SECS: i64 = 7200;
pub const DEFAULT_MAX_SESSION_TTL_SECS: i64 = 86_400;
pub const DEFAULT_AUDIT_STREAM_CAPACITY: usize = 256;
pub const DEFAULT_SESSION_REAP_INTERVAL_SECS: u64 = 30;

pub fn default_allowed_gateway_hosts() -> Vec<String> {
    DEFAULT_ALLOWED_GATEWAY_HOSTS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Admin control-plane listener configuration for `--cloud-sidecar` mode.
#[derive(Clone)]
pub enum AdminListenerConfig {
    /// Authenticated TCP listener for private control-plane traffic.
    /// Every request MUST include `Authorization: Bearer <token>`.
    Tcp {
        bind_addr: SocketAddr,
        bearer_token: SecretString,
    },
    /// Host-local Unix domain socket (`0600` permissions).
    Uds(PathBuf),
}

impl fmt::Debug for AdminListenerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp { bind_addr, .. } => f
                .debug_struct("AdminListenerConfig::Tcp")
                .field("bind_addr", bind_addr)
                .field("bearer_token", &"[REDACTED]")
                .finish(),
            Self::Uds(path) => f
                .debug_tuple("AdminListenerConfig::Uds")
                .field(path)
                .finish(),
        }
    }
}

/// All externalized configuration knobs for running `asec` in strictly in-memory `--cloud-sidecar` mode.
#[derive(Debug, Clone)]
pub struct SidecarConfig {
    pub bind_addr: IpAddr,
    pub http_port: u16,
    pub mitm_port: u16,
    pub admin_listener: AdminListenerConfig,
    pub allowed_gateway_hosts: Vec<String>,
    /// Optional advertised hostname/IP used when constructing `base_urls`, `proxy_urls`,
    /// and `mitm_proxy_url` returned to microVM sessions (e.g. `egress.internal` or `172.16.0.1`).
    pub public_proxy_host: Option<String>,
    pub default_session_ttl_secs: i64,
    pub max_session_ttl_secs: i64,
    pub audit_ring_capacity: usize,
    pub audit_stream_capacity: usize,
    pub session_reap_interval_secs: u64,
    pub debug_enabled: bool,
    pub upstream_extra_ca_pem: Option<Vec<u8>>,
}

impl SidecarConfig {
    pub fn new(admin_listener: AdminListenerConfig) -> Self {
        Self {
            bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            http_port: 8765,
            mitm_port: 8766,
            admin_listener,
            allowed_gateway_hosts: default_allowed_gateway_hosts(),
            public_proxy_host: None,
            default_session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            max_session_ttl_secs: DEFAULT_MAX_SESSION_TTL_SECS,
            audit_ring_capacity: secrets_audit::DEFAULT_IN_MEMORY_CAPACITY,
            audit_stream_capacity: DEFAULT_AUDIT_STREAM_CAPACITY,
            session_reap_interval_secs: DEFAULT_SESSION_REAP_INTERVAL_SECS,
            debug_enabled: false,
            upstream_extra_ca_pem: None,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.allowed_gateway_hosts.is_empty() {
            return Err("allowed_gateway_hosts must contain at least one host".into());
        }
        for host in &self.allowed_gateway_hosts {
            let trimmed = host.trim();
            if trimmed.is_empty()
                || trimmed.contains(char::is_whitespace)
                || trimmed.contains("://")
            {
                return Err(format!(
                    "invalid allowed_gateway_hosts entry '{host}': expected bare hostname or IP"
                ));
            }
        }
        if let Some(ref pub_host) = self.public_proxy_host {
            let trimmed = pub_host.trim();
            if trimmed.is_empty()
                || trimmed.contains(char::is_whitespace)
                || trimmed.contains("://")
            {
                return Err(format!(
                    "invalid public_proxy_host '{pub_host}': expected bare hostname or IP"
                ));
            }
        }
        if self.default_session_ttl_secs < 60 {
            return Err("default_session_ttl_secs must be at least 60".into());
        }
        if self.max_session_ttl_secs < self.default_session_ttl_secs {
            return Err(
                "max_session_ttl_secs must be greater than or equal to default_session_ttl_secs"
                    .into(),
            );
        }
        if self.audit_ring_capacity == 0 {
            return Err("audit_ring_capacity must be at least 1".into());
        }
        if self.audit_stream_capacity == 0 {
            return Err("audit_stream_capacity must be at least 1".into());
        }
        if let AdminListenerConfig::Tcp { bearer_token, .. } = &self.admin_listener
            && bearer_token.expose_secret().trim().is_empty()
        {
            return Err(
                "TCP admin listener requires a non-empty bearer token (fail-closed)".into(),
            );
        }
        Ok(())
    }
}

/// Secret item inside an atomic `POST /admin/v1/sessions` batch seed request.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct SeedSecretSpec {
    pub id: String,
    pub value: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub base_url_env: Option<String>,
    #[serde(default)]
    pub injection: Option<InjectionSpec>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub projects: Vec<String>,
}

impl fmt::Debug for SeedSecretSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeedSecretSpec")
            .field("id", &self.id)
            .field("value", &"[REDACTED]")
            .field("provider", &self.provider)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("base_url", &self.base_url)
            .field("injection", &self.injection)
            .finish()
    }
}

fn default_cloud_caller() -> String {
    "cloud-session".to_string()
}

/// Request body for `POST /admin/v1/sessions`.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct SeedSessionRequest {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default = "default_cloud_caller")]
    pub caller: String,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
    #[serde(default)]
    pub allowed_modes: Vec<AccessMode>,
    pub secrets: Vec<SeedSecretSpec>,
}

impl fmt::Debug for SeedSessionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeedSessionRequest")
            .field("session_id", &self.session_id)
            .field("caller", &self.caller)
            .field("project", &self.project)
            .field("ttl_secs", &self.ttl_secs)
            .field("secrets_count", &self.secrets.len())
            .finish()
    }
}

/// Response returned by `POST /admin/v1/sessions`. Never contains raw secret values.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SeedSessionResponse {
    pub session_id: String,
    pub lease_id: String,
    pub lease_token: String,
    pub expires_at: DateTime<Utc>,
    pub secret_ids: Vec<String>,
    pub placeholders: BTreeMap<String, String>,
    pub base_urls: BTreeMap<String, String>,
    pub proxy_urls: BTreeMap<String, String>,
    pub mitm_proxy_url: String,
    pub ca_cert_pem: String,
    pub ca_bundle_pem: String,
}

/// Request body for `PUT /admin/v1/sessions/{session_id}/secrets/{key}`.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct RotateSessionSecretRequest {
    pub value: String,
    /// Optional new TTL from now in seconds; extends both the session lease and active placeholders.
    #[serde(default)]
    pub extend_ttl_secs: Option<i64>,
}

impl fmt::Debug for RotateSessionSecretRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateSessionSecretRequest")
            .field("value", &"[REDACTED]")
            .field("extend_ttl_secs", &self.extend_ttl_secs)
            .finish()
    }
}

/// Response returned by `PUT /admin/v1/sessions/{session_id}/secrets/{key}`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RotateSessionSecretResponse {
    pub session_id: String,
    pub secret_id: String,
    pub version: u64,
    pub rotated_at: DateTime<Utc>,
    pub fingerprint: String,
    pub expires_at: DateTime<Utc>,
}

/// Response returned by `DELETE /admin/v1/sessions/{session_id}` (idempotent).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WipeSessionResponse {
    pub session_id: String,
    pub existed: bool,
    pub secrets_removed: usize,
    pub lease_revoked: bool,
}

/// Internal tracking record for a seeded cloud session.
#[derive(Debug, Clone)]
pub struct CloudSessionRecord {
    pub session_id: String,
    pub caller: String,
    pub project: Option<String>,
    pub lease_id: String,
    pub secret_ids: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl CloudSessionRecord {
    pub fn is_active(&self) -> bool {
        Utc::now() < self.expires_at
    }

    pub fn summary(&self) -> CloudSessionSummary {
        CloudSessionSummary {
            session_id: self.session_id.clone(),
            caller: self.caller.clone(),
            project: self.project.clone(),
            lease_id: self.lease_id.clone(),
            secret_ids: self.secret_ids.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            active: self.is_active(),
        }
    }
}

/// Sanitized session summary for admin listing & live debug inspection.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CloudSessionSummary {
    pub session_id: String,
    pub caller: String,
    pub project: Option<String>,
    pub lease_id: String,
    pub secret_ids: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DebugToggleRequest {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DebugToggleResponse {
    pub enabled: bool,
}

/// Sanitized live internal state snapshot exposed on the Admin plane only when debug mode is enabled.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DebugSnapshot {
    pub mode: String,
    pub version: String,
    pub pid: u32,
    pub uptime_secs: i64,
    pub panic_locked: bool,
    pub in_memory: bool,
    pub http_addr: String,
    pub mitm_addr: String,
    pub allowed_gateway_hosts: Vec<String>,
    pub secrets_count: usize,
    pub active_placeholders_count: usize,
    pub active_leases_count: usize,
    pub active_sessions: Vec<CloudSessionSummary>,
    pub audit_entries_buffered: usize,
    pub recent_audit: Vec<AuditEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DebugResponse {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<DebugSnapshot>,
}

/// Typed error returned by cloud-session operations so HTTP handlers map status codes cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    PanicLocked(String),
    BadRequest(String),
    Conflict(String),
    NotFound(String),
    Expired(String),
    Internal(String),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PanicLocked(m)
            | Self::BadRequest(m)
            | Self::Conflict(m)
            | Self::NotFound(m)
            | Self::Expired(m)
            | Self::Internal(m) => f.write_str(m),
        }
    }
}

pub fn validate_session_id(id: &str) -> Result<(), SessionError> {
    if id.is_empty() || id.len() > 128 {
        return Err(SessionError::BadRequest(
            "session_id must be 1..=128 characters".into(),
        ));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(SessionError::BadRequest(format!(
            "invalid session_id '{id}': allowed characters are [A-Za-z0-9_.-]"
        )));
    }
    Ok(())
}

/// Validated batch ready for atomic insertion into store and registry.
pub struct PreparedSeedBatch {
    pub pairs: Vec<(String, SecretString)>,
    pub metas: Vec<SecretMeta>,
}

/// Validates and builds the complete `(secret_pairs, secret_metas)` batch before any mutation occurs.
pub fn validate_and_prepare_seed_batch(
    specs: &[SeedSecretSpec],
) -> Result<PreparedSeedBatch, SessionError> {
    if specs.is_empty() {
        return Err(SessionError::BadRequest(
            "session seed requires at least one secret (empty leases cannot be scoped safely)"
                .into(),
        ));
    }

    let mut seen = HashSet::with_capacity(specs.len());
    let mut pairs = Vec::with_capacity(specs.len());
    let mut metas = Vec::with_capacity(specs.len());

    for spec in specs {
        validate_key_name(&spec.id).map_err(|e| SessionError::BadRequest(e.to_string()))?;
        if !seen.insert(spec.id.as_str()) {
            return Err(SessionError::BadRequest(format!(
                "duplicate secret id '{}' in session seed batch",
                spec.id
            )));
        }
        if spec.value.is_empty() {
            return Err(SessionError::BadRequest(format!(
                "secret '{}' value must not be empty",
                spec.id
            )));
        }
        if spec.value.contains('\0') {
            return Err(SessionError::BadRequest(format!(
                "secret '{}' value must not contain NUL bytes",
                spec.id
            )));
        }

        let mut meta = infer_secret_meta(&spec.id);
        if let Some(ref provider) = spec.provider {
            meta.provider = provider.clone();
        }
        if let Some(ref desc) = spec.description {
            meta.description = desc.clone();
        } else if meta.provider == "custom" {
            meta.description = format!("Ephemeral cloud session secret ({})", spec.id);
        }
        if !spec.allowed_hosts.is_empty() {
            for h in &spec.allowed_hosts {
                let clean = h.trim();
                if clean.is_empty() || clean.contains(char::is_whitespace) || clean.contains("://")
                {
                    return Err(SessionError::BadRequest(format!(
                        "secret '{}' has invalid allowed_hosts entry '{h}'",
                        spec.id
                    )));
                }
            }
            meta.binding.allowed_hosts = spec
                .allowed_hosts
                .iter()
                .map(|h| h.trim().to_string())
                .collect();
        }
        if meta.binding.allowed_hosts.is_empty() {
            return Err(SessionError::BadRequest(format!(
                "secret '{}' has no allowed_hosts (provide allowed_hosts explicitly for fail-closed cloud proxying)",
                spec.id
            )));
        }
        if !spec.allowed_methods.is_empty() {
            meta.binding.allowed_methods = spec.allowed_methods.clone();
        }
        if !spec.allowed_paths.is_empty() {
            meta.binding.allowed_paths = spec.allowed_paths.clone();
        }
        if let Some(ref base_url) = spec.base_url {
            let parsed = Url::parse(base_url).map_err(|e| {
                SessionError::BadRequest(format!(
                    "secret '{}' has invalid base_url '{}': {e}",
                    spec.id, base_url
                ))
            })?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(SessionError::BadRequest(format!(
                    "secret '{}' base_url must use http or https scheme",
                    spec.id
                )));
            }
            let Some(host) = parsed.host_str() else {
                return Err(SessionError::BadRequest(format!(
                    "secret '{}' base_url missing host",
                    spec.id
                )));
            };
            if !host_matches_allowlist(host, &meta.binding.allowed_hosts) {
                return Err(SessionError::BadRequest(format!(
                    "secret '{}' base_url host '{}' is not permitted by allowed_hosts ({})",
                    spec.id,
                    host,
                    meta.binding.allowed_hosts.join(", ")
                )));
            }
            meta.binding.base_url = Some(base_url.clone());
        } else if meta.binding.base_url.is_none()
            && let Some(first_host) = meta.binding.allowed_hosts.first()
        {
            let clean = strip_port(first_host).trim_start_matches("*.");
            meta.binding.base_url = Some(format!("https://{clean}"));
        }
        if let Some(ref base_url_env) = spec.base_url_env {
            meta.binding.base_url_env = Some(base_url_env.clone());
        }
        if let Some(ref injection) = spec.injection {
            meta.binding.injection = injection.clone();
        }
        for t in &spec.tags {
            if !meta.tags.contains(t) {
                meta.tags.push(t.clone());
            }
        }
        for p in &spec.projects {
            if !meta.projects.contains(p) {
                meta.projects.push(p.clone());
            }
        }
        meta.lifecycle.updated_at = Utc::now();

        pairs.push((spec.id.clone(), SecretString::from(spec.value.clone())));
        metas.push(meta);
    }

    Ok(PreparedSeedBatch { pairs, metas })
}

/// Formats `http://{host}:{port}`, bracketing IPv6 literals cleanly.
pub fn format_http_origin(host: &str, port: u16) -> String {
    let clean = strip_port(host.trim());
    if clean.contains(':') {
        format!("http://[{clean}]:{port}")
    } else {
        format!("http://{clean}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_reject_invalid_sidecar_config_fail_closed() {
        let mut cfg = SidecarConfig::new(AdminListenerConfig::Tcp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            bearer_token: SecretString::from("   "),
        });
        assert!(cfg.validate().is_err());

        cfg.admin_listener = AdminListenerConfig::Tcp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            bearer_token: SecretString::from("valid-admin-token"),
        };
        assert!(cfg.validate().is_ok());

        cfg.allowed_gateway_hosts.clear();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn should_validate_seed_batch_before_mutating_state() {
        // Empty batch rejected to prevent wildcard lease escalation.
        assert!(matches!(
            validate_and_prepare_seed_batch(&[]),
            Err(SessionError::BadRequest(_))
        ));

        // Base URL outside allowed_hosts rejected.
        let bad = vec![SeedSecretSpec {
            id: "CUSTOM_API_KEY".into(),
            value: "secret-123456".into(),
            provider: None,
            description: None,
            allowed_hosts: vec!["api.allowed.com".into()],
            allowed_methods: vec![],
            allowed_paths: vec![],
            base_url: Some("https://evil.example".into()),
            base_url_env: None,
            injection: None,
            tags: vec![],
            projects: vec![],
        }];
        assert!(matches!(
            validate_and_prepare_seed_batch(&bad),
            Err(SessionError::BadRequest(_))
        ));

        // Unknown key without allowed_hosts rejected fail-closed.
        let no_host = vec![SeedSecretSpec {
            id: "UNKNOWN_CUSTOM_TOKEN".into(),
            value: "secret-123456".into(),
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
        }];
        assert!(matches!(
            validate_and_prepare_seed_batch(&no_host),
            Err(SessionError::BadRequest(_))
        ));
    }

    #[test]
    fn should_redact_secret_values_in_debug_formatting() {
        let spec = SeedSecretSpec {
            id: "ANTHROPIC_API_KEY".into(),
            value: "sk-ant-super-secret-xyz".into(),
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
        };
        let dbg = format!("{spec:?}");
        assert!(!dbg.contains("sk-ant-super-secret-xyz"));
        assert!(dbg.contains("[REDACTED]"));

        let rot = RotateSessionSecretRequest {
            value: "ghs_super_secret_rotated".into(),
            extend_ttl_secs: None,
        };
        let rot_dbg = format!("{rot:?}");
        assert!(!rot_dbg.contains("ghs_super_secret_rotated"));
        assert!(rot_dbg.contains("[REDACTED]"));
    }
}
