use std::env;
use std::fs;
use std::path::PathBuf;

/// Resolves all filesystem and listener paths for `agent-secrets`.
/// Uses short paths under `~/.agent-secrets/run/` to stay safely under macOS's 104-byte UDS limit.
#[derive(Debug, Clone)]
pub struct DaemonPaths {
    pub home_dir: PathBuf,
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
        let user_home = env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));

        let home_dir = env::var_os("AGENT_SECRETS_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_home.join(".agent-secrets"));

        let secrets_file = env::var_os("AGENT_SECRETS_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_home.join(".secrets"));

        let http_port = env::var("AGENT_SECRETS_PORT")
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(8765);

        let mitm_port = env::var("AGENT_SECRETS_PROXY_PORT")
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(8766);

        Self::new(home_dir, secrets_file, http_port, mitm_port)
    }

    pub fn new(home_dir: PathBuf, secrets_file: PathBuf, http_port: u16, mitm_port: u16) -> Self {
        let run_dir = home_dir.join("run");
        let agent_sock = run_dir.join("agent.sock");
        let admin_sock = run_dir.join("admin.sock");
        Self {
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
