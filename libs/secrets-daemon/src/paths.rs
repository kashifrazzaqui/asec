use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Persistent user preferences stored in `<home_dir>/config.toml`.
/// Precedence: CLI flags > environment variables (`AGENT_SECRETS_*`) > `config.toml` > defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitm_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_gateway_hosts: Option<Vec<String>>,
}

impl DaemonConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        let parsed: Self = toml::from_str(&raw)?;
        Ok(parsed)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(self)?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.toml");
        let tmp = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!(".{file_name}.tmp.{}", std::process::id()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct PathOverrides {
    pub home_dir: Option<PathBuf>,
    pub secrets_file: Option<PathBuf>,
    pub http_port: Option<u16>,
    pub mitm_port: Option<u16>,
}

/// Expands a leading `~` or `~/` using `user_home`.
pub fn expand_tilde(path: &Path, user_home: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw == "~" {
        return user_home.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return user_home.join(rest);
    }
    path.to_path_buf()
}

/// Formats `path` with a leading `~/` when it resides inside `$HOME` (for readable docs/snippets).
pub fn tilde_display(path: &Path) -> String {
    if let Some(home) = env::var_os("HOME").map(PathBuf::from)
        && let Ok(rel) = path.strip_prefix(&home)
    {
        if rel.as_os_str().is_empty() {
            return "~".to_string();
        }
        return format!("~/{}", rel.display());
    }
    path.display().to_string()
}

/// Resolves all filesystem and listener paths for `agent-secrets`.
/// Uses short paths under `~/.agent-secrets/run/` to stay safely under macOS's 104-byte UDS limit.
#[derive(Debug, Clone)]
pub struct DaemonPaths {
    pub home_dir: PathBuf,
    pub config_file: PathBuf,
    pub secrets_file: PathBuf,
    pub registry_file: PathBuf,
    pub audit_file: PathBuf,
    pub ca_dir: PathBuf,
    pub run_dir: PathBuf,
    pub agent_sock: PathBuf,
    pub admin_sock: PathBuf,
    pub lock_file: PathBuf,
    pub pid_file: PathBuf,
    pub log_file: PathBuf,
    pub agent_token_file: PathBuf,
    pub http_port: u16,
    pub mitm_port: u16,
}

impl DaemonPaths {
    pub fn from_env() -> Self {
        Self::resolve(&PathOverrides::default())
    }

    pub fn resolve(overrides: &PathOverrides) -> Self {
        let user_home = env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));

        let home_dir = overrides
            .home_dir
            .as_deref()
            .map(|p| expand_tilde(p, &user_home))
            .or_else(|| {
                env::var_os("AGENT_SECRETS_HOME")
                    .map(PathBuf::from)
                    .map(|p| expand_tilde(&p, &user_home))
            })
            .unwrap_or_else(|| user_home.join(".agent-secrets"));

        let config_file = home_dir.join("config.toml");
        let cfg = match DaemonConfig::load(&config_file) {
            Ok(c) => c,
            Err(err) => {
                tracing::warn!(
                    path = %config_file.display(),
                    error = %err,
                    "failed to parse config.toml; falling back to defaults"
                );
                DaemonConfig::default()
            }
        };

        let secrets_file = overrides
            .secrets_file
            .as_deref()
            .map(|p| expand_tilde(p, &user_home))
            .or_else(|| {
                env::var_os("AGENT_SECRETS_FILE")
                    .map(PathBuf::from)
                    .map(|p| expand_tilde(&p, &user_home))
            })
            .or_else(|| {
                cfg.secrets_file
                    .as_deref()
                    .map(Path::new)
                    .map(|p| expand_tilde(p, &user_home))
            })
            .unwrap_or_else(|| user_home.join(".secrets"));

        let http_port = overrides
            .http_port
            .or_else(|| {
                env::var("AGENT_SECRETS_PORT")
                    .ok()
                    .and_then(|s| s.parse::<u16>().ok())
            })
            .or(cfg.http_port)
            .unwrap_or(8765);

        let mitm_port = overrides
            .mitm_port
            .or_else(|| {
                env::var("AGENT_SECRETS_PROXY_PORT")
                    .ok()
                    .and_then(|s| s.parse::<u16>().ok())
            })
            .or(cfg.mitm_port)
            .unwrap_or(8766);

        Self::new(home_dir, secrets_file, http_port, mitm_port)
    }

    pub fn new(home_dir: PathBuf, secrets_file: PathBuf, http_port: u16, mitm_port: u16) -> Self {
        let run_dir = home_dir.join("run");
        let agent_sock = run_dir.join("agent.sock");
        let admin_sock = run_dir.join("admin.sock");
        Self {
            config_file: home_dir.join("config.toml"),
            registry_file: home_dir.join("registry.toml"),
            audit_file: home_dir.join("audit.jsonl"),
            ca_dir: home_dir.join("ca"),
            lock_file: run_dir.join("daemon.lock"),
            pid_file: run_dir.join("daemon.pid"),
            log_file: home_dir.join("daemon.log"),
            agent_token_file: home_dir.join("agent.token"),
            home_dir,
            secrets_file,
            run_dir,
            agent_sock,
            admin_sock,
            http_port,
            mitm_port,
        }
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        fs::create_dir_all(&self.home_dir)?;
        fs::create_dir_all(&self.run_dir)?;
        fs::create_dir_all(&self.ca_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.home_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&self.run_dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn should_roundtrip_config_toml_and_apply_precedence_with_overrides() {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("as-home");
        fs::create_dir_all(&home).unwrap();
        let cfg_path = home.join("config.toml");

        let cfg = DaemonConfig {
            secrets_file: Some(dir.path().join("custom.env").to_string_lossy().into_owned()),
            http_port: Some(9123),
            mitm_port: Some(9124),
            bind_addr: None,
            allowed_gateway_hosts: None,
        };
        cfg.save(&cfg_path).unwrap();

        let loaded = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(loaded, cfg);

        // Overrides take precedence over config.toml.
        let resolved = DaemonPaths::resolve(&PathOverrides {
            home_dir: Some(home.clone()),
            secrets_file: Some(dir.path().join("cli.env")),
            http_port: Some(9999),
            mitm_port: None,
        });
        assert_eq!(resolved.secrets_file, dir.path().join("cli.env"));
        assert_eq!(resolved.http_port, 9999);
        assert_eq!(resolved.mitm_port, 9124);
    }

    #[test]
    fn should_expand_tilde_paths_against_user_home() {
        let home = Path::new("/home/alice");
        assert_eq!(
            expand_tilde(Path::new("~/.env"), home),
            PathBuf::from("/home/alice/.env")
        );
        assert_eq!(
            expand_tilde(Path::new("~"), home),
            PathBuf::from("/home/alice")
        );
        assert_eq!(
            expand_tilde(Path::new("/etc/my.env"), home),
            PathBuf::from("/etc/my.env")
        );
    }
}
