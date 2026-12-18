use std::fs::{self, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::client::probe_health_uds;
use crate::paths::DaemonPaths;
use crate::state::HealthResponse;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(3);
const POLL_INTERVAL: Duration = Duration::from_millis(40);
const LAUNCHD_LABEL: &str = "com.agent-secrets.daemon";

/// Ensures the background daemon is running and responsive on `paths.agent_sock`.
/// Uses an exclusive `flock` lock so concurrent agent/CLI invocations never race or spawn duplicates.
pub async fn ensure_daemon_running(
    paths: &DaemonPaths,
    exe_path: &Path,
) -> anyhow::Result<HealthResponse> {
    // Fast path: already running and healthy.
    if let Ok(health) = probe_health_uds(&paths.agent_sock, Duration::from_millis(250)).await {
        return Ok(health);
    }

    paths.ensure_dirs()?;

    // Serialize concurrent startups across processes using an exclusive OS flock.
    let lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&paths.lock_file)?;
    acquire_flock(&lock_file)?;

    // Double-check after acquiring the lock (another process may have just started it).
    if let Ok(health) = probe_health_uds(&paths.agent_sock, Duration::from_millis(250)).await {
        return Ok(health);
    }

    // Remove any stale sockets left behind by an unclean crash.
    let _ = fs::remove_file(&paths.agent_sock);
    let _ = fs::remove_file(&paths.admin_sock);

    spawn_detached_daemon(paths, exe_path)?;

    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        if let Ok(health) = probe_health_uds(&paths.agent_sock, Duration::from_millis(200)).await {
            return Ok(health);
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "agent-secrets daemon failed to become ready within {}s; inspect {}",
                STARTUP_TIMEOUT.as_secs(),
                paths.log_file.display()
            );
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

fn acquire_flock(file: &fs::File) -> std::io::Result<()> {
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn spawn_detached_daemon(paths: &DaemonPaths, exe_path: &Path) -> anyhow::Result<()> {
    let log_out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.log_file)?;
    let log_err = log_out.try_clone()?;

    let mut cmd = Command::new(exe_path);
    cmd.args(["daemon", "run"])
        .env("AGENT_SECRETS_HOME", &paths.home_dir)
        .env("AGENT_SECRETS_FILE", &paths.secrets_file)
        .env("AGENT_SECRETS_PORT", paths.http_port.to_string())
        .env("AGENT_SECRETS_PROXY_PORT", paths.mitm_port.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    // Detach into its own session so the daemon outlives the spawning CLI/agent shell.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }

    cmd.spawn()?;
    Ok(())
}

/// Generates a macOS LaunchAgent plist so `agent-secrets` stays running from login onward.
pub fn render_launchd_plist(paths: &DaemonPaths, exe_path: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>daemon</string>
    <string>run</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>AGENT_SECRETS_HOME</key>
    <string>{home}</string>
    <key>AGENT_SECRETS_FILE</key>
    <string>{secrets}</string>
    <key>AGENT_SECRETS_PORT</key>
    <string>{http_port}</string>
    <key>AGENT_SECRETS_PROXY_PORT</key>
    <string>{mitm_port}</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#,
        exe = exe_path.display(),
        home = paths.home_dir.display(),
        secrets = paths.secrets_file.display(),
        http_port = paths.http_port,
        mitm_port = paths.mitm_port,
        log = paths.log_file.display(),
    )
}

pub fn launchd_plist_path() -> anyhow::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("HOME environment variable not set"))?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist")))
}

pub fn install_launchd_agent(paths: &DaemonPaths, exe_path: &Path) -> anyhow::Result<PathBuf> {
    let plist_path = launchd_plist_path()?;
    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let plist = render_launchd_plist(paths, exe_path);
    fs::write(&plist_path, plist)?;

    #[cfg(target_os = "macos")]
    {
        let uid = unsafe { libc::getuid() };
        let domain = format!("gui/{uid}");
        let _ = Command::new("launchctl")
            .args(["bootout", &domain, &plist_path.to_string_lossy()])
            .status();
        let status = Command::new("launchctl")
            .args(["bootstrap", &domain, &plist_path.to_string_lossy()])
            .status()?;
        if !status.success() {
            tracing::warn!(
                "launchctl bootstrap exited with {:?}; plist written to {}",
                status.code(),
                plist_path.display()
            );
        }
    }
    Ok(plist_path)
}

pub fn uninstall_launchd_agent() -> anyhow::Result<bool> {
    let plist_path = launchd_plist_path()?;
    if !plist_path.exists() {
        return Ok(false);
    }
    #[cfg(target_os = "macos")]
    {
        let uid = unsafe { libc::getuid() };
        let domain = format!("gui/{uid}");
        let _ = Command::new("launchctl")
            .args(["bootout", &domain, &plist_path.to_string_lossy()])
            .status();
    }
    fs::remove_file(&plist_path)?;
    Ok(true)
}
