use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("I/O error accessing registry {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse registry TOML {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("failed to serialize registry TOML: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error(
        "invalid injection spec '{0}': expected bearer, header:NAME[:PREFIX], basic:USER, query:PARAM, json:PATH, form:FIELD, or hmac:HEADER[:sha256|sha512]"
    )]
    InvalidInjectionSpec(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum Sensitivity {
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum SecretStatus {
    #[default]
    Active,
    Deprecated,
    Disabled,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ExecMode {
    /// Use placeholder + proxy when allowed_hosts is non-empty, else raw env.
    #[default]
    Auto,
    /// Inject opaque placeholder token + HTTPS_PROXY / *_BASE_URL (zero raw value in child RAM).
    Proxy,
    /// Inject real value into child process environment (with stdout/stderr scrubbing).
    Env,
    /// Write real value to an ephemeral 0600 temp file and expose its path in env.
    File,
    /// Pass real value via inherited read-only file descriptor (`/dev/fd/N`).
    Fd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum HmacAlgorithm {
    #[default]
    Sha256,
    Sha512,
}

/// How the broker injects a secret into an outbound HTTP request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
#[derive(Default)]
pub enum InjectionSpec {
    #[default]
    Bearer,
    Header {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    Basic {
        username: String,
    },
    BasicSecret {
        username_secret: String,
    },
    Query {
        param: String,
    },
    JsonBody {
        path: String,
    },
    FormBody {
        field: String,
    },
    HmacSig {
        header: String,
        #[serde(default)]
        algorithm: HmacAlgorithm,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
}

impl InjectionSpec {
    /// Parses compact CLI notation like `bearer`, `header:x-api-key`, `header:Authorization:Token `,
    /// `basic:user`, `query:api_key`, `json:auth.token`, `form:token`, `hmac:X-Signature:sha256`.
    pub fn parse_compact(spec: &str) -> Result<Self, RegistryError> {
        let trimmed = spec.trim_start();
        if trimmed.trim_end().eq_ignore_ascii_case("bearer") {
            return Ok(Self::Bearer);
        }
        let Some((kind, rest)) = trimmed.split_once(':') else {
            return Err(RegistryError::InvalidInjectionSpec(spec.to_string()));
        };
        match kind.to_ascii_lowercase().as_str() {
            "header" => {
                if let Some((name, prefix)) = rest.split_once(':') {
                    if name.trim().is_empty() {
                        return Err(RegistryError::InvalidInjectionSpec(spec.to_string()));
                    }
                    Ok(Self::Header {
                        name: name.trim().to_string(),
                        prefix: Some(prefix.to_string()),
                    })
                } else if !rest.trim().is_empty() {
                    Ok(Self::Header {
                        name: rest.trim().to_string(),
                        prefix: None,
                    })
                } else {
                    Err(RegistryError::InvalidInjectionSpec(spec.to_string()))
                }
            }
            "basic" => Ok(Self::Basic {
                username: rest.to_string(),
            }),
            "basic-secret" | "basic_secret" => {
                if rest.trim().is_empty() {
                    return Err(RegistryError::InvalidInjectionSpec(spec.to_string()));
                }
                Ok(Self::BasicSecret {
                    username_secret: rest.trim().to_string(),
                })
            }
            "query" => {
                if rest.trim().is_empty() {
                    return Err(RegistryError::InvalidInjectionSpec(spec.to_string()));
                }
                Ok(Self::Query {
                    param: rest.trim().to_string(),
                })
            }
            "json" | "json_body" => {
                if rest.trim().is_empty() {
                    return Err(RegistryError::InvalidInjectionSpec(spec.to_string()));
                }
                Ok(Self::JsonBody {
                    path: rest.trim().to_string(),
                })
            }
            "form" | "form_body" => {
                if rest.trim().is_empty() {
                    return Err(RegistryError::InvalidInjectionSpec(spec.to_string()));
                }
                Ok(Self::FormBody {
                    field: rest.trim().to_string(),
                })
            }
            "hmac" | "hmac_sig" => {
                let parts: Vec<&str> = rest.splitn(3, ':').collect();
                let header = parts.first().copied().unwrap_or("").trim();
                if header.is_empty() {
                    return Err(RegistryError::InvalidInjectionSpec(spec.to_string()));
                }
                let alg = match parts
                    .get(1)
                    .copied()
                    .unwrap_or("sha256")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "sha256" => HmacAlgorithm::Sha256,
                    "sha512" => HmacAlgorithm::Sha512,
                    _ => return Err(RegistryError::InvalidInjectionSpec(spec.to_string())),
                };
                let prefix = parts.get(2).map(|p| (*p).to_string());
                Ok(Self::HmacSig {
                    header: header.to_string(),
                    algorithm: alg,
                    prefix,
                })
            }
            _ => Err(RegistryError::InvalidInjectionSpec(spec.to_string())),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SecretBinding {
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default)]
    pub injection: InjectionSpec,
    #[serde(default = "default_true")]
    pub allow_raw_exec: bool,
    #[serde(default)]
    pub allowed_commands: Vec<String>,
    #[serde(default)]
    pub default_exec_mode: ExecMode,
    /// Optional env var name used for SDK base_url override in proxy exec mode (e.g. OPENAI_BASE_URL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url_env: Option<String>,
}

fn default_true() -> bool {
    true
}

impl Default for SecretBinding {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            allowed_methods: Vec::new(),
            allowed_paths: Vec::new(),
            base_url: None,
            injection: InjectionSpec::Bearer,
            allow_raw_exec: true,
            allowed_commands: Vec::new(),
            default_exec_mode: ExecMode::Auto,
            base_url_env: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SecretLifecycle {
    #[serde(default)]
    pub status: SecretStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<String>,
    #[serde(default = "default_version")]
    pub version: u64,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_interval_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_url: Option<String>,
}

fn default_version() -> u64 {
    1
}

impl Default for SecretLifecycle {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            status: SecretStatus::Active,
            replaced_by: None,
            version: 1,
            created_at: now,
            updated_at: now,
            rotated_at: None,
            expires_at: None,
            rotation_interval_days: None,
            rotation_url: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HealthcheckConfig {
    #[serde(default = "default_get")]
    pub method: String,
    pub url: String,
    #[serde(default = "default_expect_status")]
    pub expect_status: Vec<u16>,
}

fn default_get() -> String {
    "GET".to_string()
}

fn default_expect_status() -> Vec<u16> {
    vec![200]
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SecretMeta {
    pub id: String,
    #[serde(default = "default_provider")]
    pub provider: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_env")]
    pub environment: String,
    #[serde(default)]
    pub projects: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub sensitivity: Sensitivity,
    #[serde(default)]
    pub binding: SecretBinding,
    #[serde(default)]
    pub lifecycle: SecretLifecycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<HealthcheckConfig>,
}

fn default_provider() -> String {
    "custom".to_string()
}

fn default_env() -> String {
    "default".to_string()
}

impl SecretMeta {
    pub fn is_expiring_within(&self, days: i64) -> bool {
        if let Some(exp) = self.lifecycle.expires_at {
            let now = Utc::now();
            exp > now && exp <= now + Duration::days(days)
        } else {
            false
        }
    }

    pub fn is_expired(&self) -> bool {
        self.lifecycle
            .expires_at
            .map(|exp| exp <= Utc::now())
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExecProfile {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub mode: ExecMode,
    /// Optional mapping from target env var name -> secret ID (defaults to secret ID itself).
    #[serde(default)]
    pub env_map: BTreeMap<String, String>,
    #[serde(default)]
    pub allowed_commands: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    Http,
    ReverseProxy,
    MitmProxy,
    ExecProxy,
    ExecRaw,
    Render,
    Sign,
    Check,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LeaseRecord {
    pub id: String,
    /// Hex-encoded SHA-256 hash of the bearer token; raw token is never persisted.
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub token_hash: String,
    pub caller: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Empty means all active secrets are visible.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Empty means all modes allowed by each secret's policy are permitted.
    #[serde(default)]
    pub allowed_modes: Vec<AccessMode>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub revoked: bool,
}

impl LeaseRecord {
    pub fn is_valid(&self) -> bool {
        !self.revoked && self.expires_at > Utc::now()
    }

    pub fn mint(
        caller: impl Into<String>,
        project: Option<String>,
        secrets: Vec<String>,
        allowed_modes: Vec<AccessMode>,
        ttl: Duration,
    ) -> (Self, String) {
        let mut raw = [0u8; 24];
        rand::rng().fill_bytes(&mut raw);
        let token = format!("as_sess_{}", hex::encode(raw));
        let token_hash = hash_token(&token);
        let now = Utc::now();
        let record = Self {
            id: format!("lease_{}", &Uuid::new_v4().simple().to_string()[..12]),
            token_hash,
            caller: caller.into(),
            project,
            secrets,
            allowed_modes,
            created_at: now,
            expires_at: now + ttl,
            revoked: false,
        };
        (record, token)
    }

    /// Safe view without `token_hash` for agent/CLI display.
    pub fn sanitized(&self) -> LeaseSummary {
        LeaseSummary {
            id: self.id.clone(),
            caller: self.caller.clone(),
            project: self.project.clone(),
            secrets: self.secrets.clone(),
            allowed_modes: self.allowed_modes.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            revoked: self.revoked,
            active: self.is_valid(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LeaseSummary {
    pub id: String,
    pub caller: String,
    pub project: Option<String>,
    pub secrets: Vec<String>,
    pub allowed_modes: Vec<AccessMode>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub active: bool,
}

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistryData {
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretMeta>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ExecProfile>,
    #[serde(default)]
    pub leases: BTreeMap<String, LeaseRecord>,
}

#[derive(Debug, Clone)]
enum RegistryBackend {
    File(PathBuf),
    Memory,
}

const IN_MEMORY_REGISTRY_PATH: &str = ":memory:";

#[derive(Debug, Clone)]
pub struct Registry {
    backend: RegistryBackend,
    pub data: RegistryData,
}

impl Registry {
    pub fn load(path: impl Into<PathBuf>) -> Result<Self, RegistryError> {
        let path = path.into();
        if !path.exists() {
            return Ok(Self {
                backend: RegistryBackend::File(path),
                data: RegistryData::default(),
            });
        }
        let raw = fs::read_to_string(&path).map_err(|source| RegistryError::Io {
            path: path.clone(),
            source,
        })?;
        let mut data: RegistryData =
            toml::from_str(&raw).map_err(|source| RegistryError::Parse {
                path: path.clone(),
                source,
            })?;
        // Ensure every entry's `id` matches its map key.
        for (k, v) in &mut data.secrets {
            if v.id.is_empty() {
                v.id = k.clone();
            }
        }
        for (k, v) in &mut data.profiles {
            if v.name.is_empty() {
                v.name = k.clone();
            }
        }
        Ok(Self {
            backend: RegistryBackend::File(path),
            data,
        })
    }

    /// Creates a strictly RAM-only registry whose `save()` is a zero-I/O no-op.
    pub fn in_memory() -> Self {
        Self {
            backend: RegistryBackend::Memory,
            data: RegistryData::default(),
        }
    }

    pub fn is_in_memory(&self) -> bool {
        matches!(self.backend, RegistryBackend::Memory)
    }

    pub fn path(&self) -> &Path {
        match &self.backend {
            RegistryBackend::File(path) => path.as_path(),
            RegistryBackend::Memory => Path::new(IN_MEMORY_REGISTRY_PATH),
        }
    }

    pub fn save(&self) -> Result<(), RegistryError> {
        let RegistryBackend::File(ref path) = self.backend else {
            return Ok(());
        };
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            fs::create_dir_all(parent).map_err(|source| RegistryError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let body = toml::to_string_pretty(&self.data)?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("registry.toml");
        let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
        let mut file = create_secure_file(&tmp)?;
        file.write_all(body.as_bytes())
            .map_err(|source| RegistryError::Io {
                path: tmp.clone(),
                source,
            })?;
        file.sync_all().map_err(|source| RegistryError::Io {
            path: tmp.clone(),
            source,
        })?;
        drop(file);
        fs::rename(&tmp, path).map_err(|source| RegistryError::Io {
            path: path.clone(),
            source,
        })?;
        Ok(())
    }

    /// Synchronizes keys from `~/.secrets` into the registry, inferring provider metadata for any
    /// newly discovered keys without overwriting existing human-curated entries.
    pub fn sync_keys(&mut self, keys: &[String]) -> Vec<SecretMeta> {
        let mut added = Vec::new();
        for key in keys {
            if !self.data.secrets.contains_key(key) {
                let meta = infer_secret_meta(key);
                self.data.secrets.insert(key.clone(), meta.clone());
                added.push(meta);
            }
        }
        added
    }

    pub fn find_lease_by_token(&self, token: &str) -> Option<&LeaseRecord> {
        let target = hash_token(token);
        self.data
            .leases
            .values()
            .find(|lease| lease.token_hash == target)
    }
}

#[cfg(unix)]
fn create_secure_file(path: &Path) -> Result<fs::File, RegistryError> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| RegistryError::Io {
            path: path.to_path_buf(),
            source,
        })
}

#[cfg(not(unix))]
fn create_secure_file(path: &Path) -> Result<fs::File, RegistryError> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|source| RegistryError::Io {
            path: path.to_path_buf(),
            source,
        })
}

/// Built-in provider catalog that infers sensible defaults from common environment variable names.
pub fn infer_secret_meta(key: &str) -> SecretMeta {
    let upper = key.to_ascii_uppercase();
    let mut meta = SecretMeta {
        id: key.to_string(),
        provider: "custom".to_string(),
        description: format!("Secret imported from ~/.secrets ({key})"),
        environment: infer_environment(&upper),
        projects: Vec::new(),
        tags: Vec::new(),
        sensitivity: Sensitivity::Medium,
        binding: SecretBinding::default(),
        lifecycle: SecretLifecycle::default(),
        healthcheck: None,
    };

    if upper.contains("OPENAI") {
        meta.provider = "openai".into();
        meta.description = "OpenAI API key".into();
        meta.tags = vec!["llm".into(), "ai".into()];
        meta.binding.allowed_hosts = vec!["api.openai.com".into()];
        meta.binding.base_url = Some("https://api.openai.com".into());
        meta.binding.base_url_env = Some("OPENAI_BASE_URL".into());
        meta.binding.injection = InjectionSpec::Bearer;
        meta.healthcheck = Some(HealthcheckConfig {
            method: "GET".into(),
            url: "https://api.openai.com/v1/models".into(),
            expect_status: vec![200],
        });
    } else if upper.contains("ANTHROPIC") {
        meta.provider = "anthropic".into();
        meta.description = "Anthropic API key".into();
        meta.tags = vec!["llm".into(), "ai".into()];
        meta.binding.allowed_hosts = vec!["api.anthropic.com".into()];
        meta.binding.base_url = Some("https://api.anthropic.com".into());
        meta.binding.base_url_env = Some("ANTHROPIC_BASE_URL".into());
        meta.binding.injection = InjectionSpec::Header {
            name: "x-api-key".into(),
            prefix: None,
        };
    } else if upper.contains("GEMINI") || upper.starts_with("GOOGLE_API_") {
        meta.provider = "google-gemini".into();
        meta.description = "Google Gemini API key".into();
        meta.tags = vec!["llm".into(), "ai".into()];
        meta.binding.allowed_hosts = vec!["generativelanguage.googleapis.com".into()];
        meta.binding.base_url = Some("https://generativelanguage.googleapis.com".into());
        meta.binding.injection = InjectionSpec::Header {
            name: "x-goog-api-key".into(),
            prefix: None,
        };
    } else if upper.contains("AGENT_MAIL") || upper.contains("AGENTMAIL") {
        meta.provider = "agentmail".into();
        meta.description = "AgentMail API key".into();
        meta.tags = vec!["email".into(), "agent".into()];
        meta.sensitivity = Sensitivity::High;
        meta.binding.allowed_hosts = vec!["api.agentmail.to".into()];
        meta.binding.base_url = Some("https://api.agentmail.to".into());
        meta.binding.injection = InjectionSpec::Bearer;
        meta.healthcheck = Some(HealthcheckConfig {
            method: "GET".into(),
            url: "https://api.agentmail.to/v0/inboxes".into(),
            expect_status: vec![200],
        });
    } else if upper.contains("FIREWORKS") {
        meta.provider = "fireworks".into();
        meta.description = "Fireworks AI API key".into();
        meta.tags = vec!["llm".into(), "ai".into()];
        meta.binding.allowed_hosts = vec!["api.fireworks.ai".into()];
        meta.binding.base_url = Some("https://api.fireworks.ai".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("TAVILY") {
        meta.provider = "tavily".into();
        meta.description = "Tavily Search API key".into();
        meta.tags = vec!["search".into()];
        meta.binding.allowed_hosts = vec!["api.tavily.com".into()];
        meta.binding.base_url = Some("https://api.tavily.com".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("JUICE") {
        meta.provider = "juice".into();
        meta.description = "Juice visual design API key".into();
        meta.tags = vec!["design".into()];
        meta.binding.allowed_hosts = vec!["api.tryjuice.ai".into()];
        meta.binding.base_url = Some("https://api.tryjuice.ai".into());
        meta.binding.injection = InjectionSpec::Bearer;
        meta.healthcheck = Some(HealthcheckConfig {
            method: "GET".into(),
            url: "https://api.tryjuice.ai/v1/me".into(),
            expect_status: vec![200],
        });
    } else if upper.contains("JEV") || upper.contains("TYPESAFE") {
        meta.provider = "typesafe-jev".into();
        meta.description = "TypeSafe Jev API key".into();
        meta.tags = vec!["ai".into()];
        meta.binding.allowed_hosts = vec!["api.typesafe.ai".into()];
        meta.binding.base_url = Some("https://api.typesafe.ai".into());
        meta.binding.injection = InjectionSpec::Bearer;
        meta.healthcheck = Some(HealthcheckConfig {
            method: "GET".into(),
            url: "https://api.typesafe.ai/v1/models".into(),
            expect_status: vec![200],
        });
    } else if upper.contains("PORKBUN") {
        meta.provider = "porkbun".into();
        meta.description = "Porkbun domain/DNS API credential".into();
        meta.tags = vec!["dns".into(), "domains".into()];
        meta.sensitivity = Sensitivity::High;
        meta.binding.allowed_hosts = vec!["api.porkbun.com".into()];
        meta.binding.base_url = Some("https://api.porkbun.com".into());
        meta.binding.injection = if upper.contains("SECRET") {
            InjectionSpec::Header {
                name: "X-Secret-API-Key".into(),
                prefix: None,
            }
        } else {
            InjectionSpec::Header {
                name: "X-API-Key".into(),
                prefix: None,
            }
        };
    } else if upper.contains("POSTHOG") {
        meta.provider = "posthog".into();
        meta.description = "PostHog analytics API key".into();
        meta.tags = vec!["analytics".into()];
        meta.binding.allowed_hosts = vec!["us.posthog.com".into(), "eu.posthog.com".into()];
        meta.binding.base_url = Some("https://us.posthog.com".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("SENTRY") {
        meta.provider = "sentry".into();
        meta.description = "Sentry API token".into();
        meta.tags = vec!["observability".into()];
        meta.binding.allowed_hosts = vec!["sentry.io".into(), "*.sentry.io".into()];
        meta.binding.base_url = Some("https://sentry.io".into());
        meta.binding.injection = InjectionSpec::Bearer;
        meta.healthcheck = Some(HealthcheckConfig {
            method: "GET".into(),
            url: "https://sentry.io/api/0/".into(),
            expect_status: vec![200],
        });
    } else if upper.contains("GITHUB") || upper.starts_with("GH_") {
        meta.provider = "github".into();
        meta.description = "GitHub personal access token".into();
        meta.tags = vec!["git".into(), "scm".into()];
        meta.sensitivity = Sensitivity::High;
        meta.binding.allowed_hosts = vec!["api.github.com".into(), "github.com".into()];
        meta.binding.base_url = Some("https://api.github.com".into());
        meta.binding.injection = InjectionSpec::Bearer;
        meta.healthcheck = Some(HealthcheckConfig {
            method: "GET".into(),
            url: "https://api.github.com/user".into(),
            expect_status: vec![200],
        });
    } else if upper.contains("GITLAB") || upper.starts_with("GL_") {
        meta.provider = "gitlab".into();
        meta.description = "GitLab personal access token".into();
        meta.tags = vec!["git".into(), "scm".into()];
        meta.sensitivity = Sensitivity::High;
        meta.binding.allowed_hosts = vec!["gitlab.com".into()];
        meta.binding.base_url = Some("https://gitlab.com".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("BITBUCKET") {
        meta.provider = "bitbucket".into();
        meta.description = "Bitbucket API token".into();
        meta.tags = vec!["git".into(), "scm".into()];
        meta.sensitivity = Sensitivity::High;
        meta.binding.allowed_hosts = vec!["bitbucket.org".into(), "api.bitbucket.org".into()];
        meta.binding.base_url = Some("https://api.bitbucket.org".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("STRIPE") {
        meta.provider = "stripe".into();
        meta.description = "Stripe API key".into();
        meta.tags = vec!["billing".into(), "payments".into()];
        meta.sensitivity = Sensitivity::Critical;
        meta.binding.allowed_hosts = vec!["api.stripe.com".into()];
        meta.binding.base_url = Some("https://api.stripe.com".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("RESEND") {
        meta.provider = "resend".into();
        meta.description = "Resend transactional email API key".into();
        meta.tags = vec!["email".into()];
        meta.binding.allowed_hosts = vec!["api.resend.com".into()];
        meta.binding.base_url = Some("https://api.resend.com".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("CLOUDFLARE") || upper.starts_with("CF_") {
        meta.provider = "cloudflare".into();
        meta.description = "Cloudflare API token".into();
        meta.tags = vec!["infra".into(), "dns".into()];
        meta.sensitivity = Sensitivity::High;
        meta.binding.allowed_hosts = vec!["api.cloudflare.com".into()];
        meta.binding.base_url = Some("https://api.cloudflare.com".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("VERCEL") {
        meta.provider = "vercel".into();
        meta.description = "Vercel API token".into();
        meta.tags = vec!["deploy".into()];
        meta.binding.allowed_hosts = vec!["api.vercel.com".into()];
        meta.binding.base_url = Some("https://api.vercel.com".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("LINEAR") {
        meta.provider = "linear".into();
        meta.description = "Linear API key".into();
        meta.tags = vec!["issues".into()];
        meta.binding.allowed_hosts = vec!["api.linear.app".into()];
        meta.binding.base_url = Some("https://api.linear.app".into());
        meta.binding.injection = InjectionSpec::Header {
            name: "Authorization".into(),
            prefix: None,
        };
    } else if upper.contains("SLACK") {
        meta.provider = "slack".into();
        meta.description = "Slack API token".into();
        meta.tags = vec!["chat".into()];
        meta.binding.allowed_hosts = vec!["slack.com".into(), "hooks.slack.com".into()];
        meta.binding.base_url = Some("https://slack.com".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("EXA") {
        meta.provider = "exa".into();
        meta.description = "Exa search API key".into();
        meta.tags = vec!["search".into()];
        meta.binding.allowed_hosts = vec!["api.exa.ai".into()];
        meta.binding.base_url = Some("https://api.exa.ai".into());
        meta.binding.injection = InjectionSpec::Header {
            name: "x-api-key".into(),
            prefix: None,
        };
    } else if upper.contains("BRAVE") {
        meta.provider = "brave".into();
        meta.description = "Brave Search API key".into();
        meta.tags = vec!["search".into()];
        meta.binding.allowed_hosts = vec!["api.search.brave.com".into()];
        meta.binding.base_url = Some("https://api.search.brave.com".into());
        meta.binding.injection = InjectionSpec::Header {
            name: "X-Subscription-Token".into(),
            prefix: None,
        };
    } else if upper.contains("PERPLEXITY") || upper.starts_with("PPLX_") {
        meta.provider = "perplexity".into();
        meta.description = "Perplexity API key".into();
        meta.tags = vec!["llm".into(), "search".into()];
        meta.binding.allowed_hosts = vec!["api.perplexity.ai".into()];
        meta.binding.base_url = Some("https://api.perplexity.ai".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("GROQ") {
        meta.provider = "groq".into();
        meta.description = "Groq API key".into();
        meta.tags = vec!["llm".into()];
        meta.binding.allowed_hosts = vec!["api.groq.com".into()];
        meta.binding.base_url = Some("https://api.groq.com".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("HUGGINGFACE") || upper.starts_with("HF_") {
        meta.provider = "huggingface".into();
        meta.description = "Hugging Face API token".into();
        meta.tags = vec!["ml".into()];
        meta.binding.allowed_hosts = vec![
            "huggingface.co".into(),
            "api-inference.huggingface.co".into(),
            "router.huggingface.co".into(),
        ];
        meta.binding.base_url = Some("https://huggingface.co".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("NPM") {
        meta.provider = "npm".into();
        meta.description = "npm registry token".into();
        meta.tags = vec!["packages".into()];
        meta.binding.allowed_hosts = vec!["registry.npmjs.org".into()];
        meta.binding.base_url = Some("https://registry.npmjs.org".into());
        meta.binding.injection = InjectionSpec::Bearer;
    } else if upper.contains("DATABASE_URL")
        || upper.contains("POSTGRES")
        || upper.contains("REDIS")
    {
        meta.provider = "database".into();
        meta.description = "Database connection string".into();
        meta.tags = vec!["db".into()];
        meta.sensitivity = Sensitivity::High;
        meta.binding.default_exec_mode = ExecMode::Env;
    } else if upper.starts_with("AWS_") {
        meta.provider = "aws".into();
        meta.description = "AWS credential".into();
        meta.tags = vec!["cloud".into(), "aws".into()];
        meta.sensitivity = Sensitivity::Critical;
        meta.binding.default_exec_mode = ExecMode::Env;
    }

    meta
}

fn infer_environment(upper: &str) -> String {
    if upper.contains("PROD") || upper.contains("LIVE") || upper.contains("MASTER") {
        "prod".into()
    } else if upper.contains("STAGING") || upper.contains("STAGE") {
        "staging".into()
    } else if upper.contains("DEV") || upper.contains("TEST") || upper.contains("SANDBOX") {
        "dev".into()
    } else {
        "default".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn should_infer_provider_hosts_and_injection_when_importing_known_keys() {
        let openai = infer_secret_meta("OPENAI_API_KEY");
        assert_eq!(openai.provider, "openai");
        assert_eq!(openai.binding.allowed_hosts, vec!["api.openai.com"]);
        assert_eq!(openai.binding.injection, InjectionSpec::Bearer);

        let anthropic = infer_secret_meta("ANTHROPIC_API_KEY");
        assert_eq!(
            anthropic.binding.injection,
            InjectionSpec::Header {
                name: "x-api-key".into(),
                prefix: None
            }
        );

        let porkbun_sec = infer_secret_meta("PORKBUN_SECRET_KEY");
        assert_eq!(
            porkbun_sec.binding.injection,
            InjectionSpec::Header {
                name: "X-Secret-API-Key".into(),
                prefix: None
            }
        );
    }

    #[test]
    fn should_parse_all_compact_injection_specs_when_valid() {
        assert_eq!(
            InjectionSpec::parse_compact("bearer").unwrap(),
            InjectionSpec::Bearer
        );
        assert_eq!(
            InjectionSpec::parse_compact("header:Authorization:Token ").unwrap(),
            InjectionSpec::Header {
                name: "Authorization".into(),
                prefix: Some("Token ".into())
            }
        );
        assert_eq!(
            InjectionSpec::parse_compact("json:auth.api_key").unwrap(),
            InjectionSpec::JsonBody {
                path: "auth.api_key".into()
            }
        );
        assert_eq!(
            InjectionSpec::parse_compact("query:key").unwrap(),
            InjectionSpec::Query {
                param: "key".into()
            }
        );
        assert_eq!(
            InjectionSpec::parse_compact("form:token").unwrap(),
            InjectionSpec::FormBody {
                field: "token".into()
            }
        );
        assert_eq!(
            InjectionSpec::parse_compact("hmac:X-Sig:sha512:v1=").unwrap(),
            InjectionSpec::HmacSig {
                header: "X-Sig".into(),
                algorithm: HmacAlgorithm::Sha512,
                prefix: Some("v1=".into())
            }
        );
        assert!(InjectionSpec::parse_compact("bogus:foo").is_err());
    }

    #[test]
    fn should_roundtrip_registry_and_match_hashed_leases_when_saved() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("registry.toml");
        let mut reg = Registry::load(&path).unwrap();
        reg.sync_keys(&["OPENAI_API_KEY".into(), "CUSTOM_TOKEN".into()]);

        let (lease, raw_token) = LeaseRecord::mint(
            "claude-code",
            Some("demo".into()),
            vec!["OPENAI_API_KEY".into()],
            vec![],
            Duration::hours(2),
        );
        reg.data.leases.insert(lease.id.clone(), lease);
        reg.save().unwrap();

        let disk_text = fs::read_to_string(&path).unwrap();
        assert!(!disk_text.contains(&raw_token));

        let loaded = Registry::load(&path).unwrap();
        assert_eq!(loaded.data.secrets.len(), 2);
        let found = loaded.find_lease_by_token(&raw_token).unwrap();
        assert!(found.is_valid());
        assert_eq!(found.caller, "claude-code");
    }

    #[test]
    fn should_operate_without_disk_io_when_registry_is_in_memory() {
        let mut reg = Registry::in_memory();
        assert!(reg.is_in_memory());
        assert_eq!(reg.path(), Path::new(":memory:"));

        let added = reg.sync_keys(&["ANTHROPIC_API_KEY".into()]);
        assert_eq!(added.len(), 1);
        reg.save().unwrap();
        assert!(!Path::new(":memory:").exists());

        let (lease, raw_token) = LeaseRecord::mint(
            "cloud-session",
            None,
            vec!["ANTHROPIC_API_KEY".into()],
            vec![],
            Duration::hours(1),
        );
        reg.data.leases.insert(lease.id.clone(), lease);
        assert!(reg.find_lease_by_token(&raw_token).is_some());
    }
}
