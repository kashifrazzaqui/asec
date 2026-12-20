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
const SYSTEMD_UNIT_NAME: &str = "agent-secrets.service";

pub struct InstalledService {
    pub manager: &'static str,
    pub path: PathBuf,
}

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

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn systemd_escape(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Generates a macOS LaunchAgent plist so `agent-secrets` stays running from login onward.
pub fn render_launchd_plist(paths: &DaemonPaths, exe_path: &Path) -> String {
    let exe = xml_escape(&exe_path.to_string_lossy());
    let home = xml_escape(&paths.home_dir.to_string_lossy());
    let secrets = xml_escape(&paths.secrets_file.to_string_lossy());
    let log = xml_escape(&paths.log_file.to_string_lossy());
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
        http_port = paths.http_port,
        mitm_port = paths.mitm_port,
    )
}

/// Generates a Linux `systemd --user` service unit so `agent-secrets` stays running from login onward.
pub fn render_systemd_unit(paths: &DaemonPaths, exe_path: &Path) -> String {
    let exe = systemd_escape(&exe_path.to_string_lossy());
    let home = systemd_escape(&paths.home_dir.to_string_lossy());
    let secrets = systemd_escape(&paths.secrets_file.to_string_lossy());
    format!(
        r#"[Unit]
Description=agent-secrets local credential broker daemon
After=network.target

[Service]
Type=simple
ExecStart="{exe}" daemon run
Environment="AGENT_SECRETS_HOME={home}"
Environment="AGENT_SECRETS_FILE={secrets}"
Environment="AGENT_SECRETS_PORT={http_port}"
Environment="AGENT_SECRETS_PROXY_PORT={mitm_port}"
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
"#,
        http_port = paths.http_port,
        mitm_port = paths.mitm_port,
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

pub fn systemd_unit_path() -> anyhow::Result<PathBuf> {
    let config_home = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .ok_or_else(|| anyhow::anyhow!("HOME or XDG_CONFIG_HOME environment variable not set"))?;
    Ok(config_home
        .join("systemd")
        .join("user")
        .join(SYSTEMD_UNIT_NAME))
}

pub fn install_launchd_agent(paths: &DaemonPaths, exe_path: &Path) -> anyhow::Result<PathBuf> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (paths, exe_path);
        anyhow::bail!("macOS LaunchAgent installation is only supported on macOS");
    }

    #[cfg(target_os = "macos")]
    {
        let plist_path = launchd_plist_path()?;
        if let Some(parent) = plist_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let plist = render_launchd_plist(paths, exe_path);
        fs::write(&plist_path, plist)?;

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
        Ok(plist_path)
    }
}

pub fn uninstall_launchd_agent() -> anyhow::Result<bool> {
    #[cfg(not(target_os = "macos"))]
    {
        anyhow::bail!("macOS LaunchAgent uninstallation is only supported on macOS");
    }

    #[cfg(target_os = "macos")]
    {
        let plist_path = launchd_plist_path()?;
        if !plist_path.exists() {
            return Ok(false);
        }
        let uid = unsafe { libc::getuid() };
        let domain = format!("gui/{uid}");
        let _ = Command::new("launchctl")
            .args(["bootout", &domain, &plist_path.to_string_lossy()])
            .status();
        fs::remove_file(&plist_path)?;
        Ok(true)
    }
}

pub fn install_systemd_user_service(
    paths: &DaemonPaths,
    exe_path: &Path,
) -> anyhow::Result<PathBuf> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (paths, exe_path);
        anyhow::bail!("systemd user service installation is only supported on Linux");
    }

    #[cfg(target_os = "linux")]
    {
        let unit_path = systemd_unit_path()?;
        if let Some(parent) = unit_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let unit = render_systemd_unit(paths, exe_path);
        fs::write(&unit_path, unit)?;

        match Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status()
        {
            Ok(status) if status.success() => {
                let enable = Command::new("systemctl")
                    .args(["--user", "enable", "--now", SYSTEMD_UNIT_NAME])
                    .status();
                if let Ok(st) = enable
                    && !st.success()
                {
                    tracing::warn!(
                        "systemctl --user enable --now exited with {:?}; unit written to {}",
                        st.code(),
                        unit_path.display()
                    );
                }
            }
            Ok(status) => {
                tracing::warn!(
                    "systemctl --user daemon-reload exited with {:?}; unit written to {}",
                    status.code(),
                    unit_path.display()
                );
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "systemctl not available; wrote unit file to {}",
                    unit_path.display()
                );
            }
        }
        Ok(unit_path)
    }
}

pub fn uninstall_systemd_user_service() -> anyhow::Result<bool> {
    #[cfg(not(target_os = "linux"))]
    {
        anyhow::bail!("systemd user service uninstallation is only supported on Linux");
    }

    #[cfg(target_os = "linux")]
    {
        let unit_path = systemd_unit_path()?;
        if !unit_path.exists() {
            return Ok(false);
        }
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", SYSTEMD_UNIT_NAME])
            .status();
        fs::remove_file(&unit_path)?;
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        Ok(true)
    }
}

/// Installs the OS-appropriate user login service (macOS LaunchAgent or Linux systemd user unit).
pub fn install_background_service(
    paths: &DaemonPaths,
    exe_path: &Path,
) -> anyhow::Result<InstalledService> {
    #[cfg(target_os = "macos")]
    {
        let path = install_launchd_agent(paths, exe_path)?;
        Ok(InstalledService {
            manager: "macOS LaunchAgent",
            path,
        })
    }
    #[cfg(target_os = "linux")]
    {
        let path = install_systemd_user_service(paths, exe_path)?;
        Ok(InstalledService {
            manager: "Linux systemd user service",
            path,
        })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (paths, exe_path);
        anyhow::bail!(
            "`asec daemon install` is currently supported on macOS (launchd) and Linux (systemd --user); the daemon still auto-starts automatically on first command use"
        );
    }
}

/// Removes the OS-appropriate user login service if installed.
pub fn uninstall_background_service() -> anyhow::Result<Option<&'static str>> {
    #[cfg(target_os = "macos")]
    {
        if uninstall_launchd_agent()? {
            Ok(Some("macOS LaunchAgent"))
        } else {
            Ok(None)
        }
    }
    #[cfg(target_os = "linux")]
    {
        if uninstall_systemd_user_service()? {
            Ok(Some("Linux systemd user service"))
        } else {
            Ok(None)
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        anyhow::bail!(
            "`asec daemon uninstall` is currently supported on macOS (launchd) and Linux (systemd --user)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_escape_xml_special_chars_in_launchd_plist() {
        let paths = DaemonPaths::new(
            PathBuf::from("/tmp/a&b<dir>"),
            PathBuf::from("/tmp/user's/.secrets"),
            8765,
            8766,
        );
        let plist = render_launchd_plist(&paths, Path::new("/usr/local/bin/asec"));
        assert!(plist.contains("/tmp/a&amp;b&lt;dir&gt;"));
        assert!(plist.contains("/tmp/user&apos;s/.secrets"));
        assert!(plist.contains("<string>com.agent-secrets.daemon</string>"));
    }

    #[test]
    fn should_render_valid_systemd_user_unit_with_escaped_paths() {
        let paths = DaemonPaths::new(
            PathBuf::from("/home/dev/.agent-secrets"),
            PathBuf::from("/home/dev/.secrets"),
            8765,
            8766,
        );
        let unit = render_systemd_unit(&paths, Path::new("/home/dev/.cargo/bin/asec"));
        assert!(unit.contains("ExecStart=\"/home/dev/.cargo/bin/asec\" daemon run"));
        assert!(unit.contains("Environment=\"AGENT_SECRETS_HOME=/home/dev/.agent-secrets\""));
        assert!(unit.contains("Environment=\"AGENT_SECRETS_FILE=/home/dev/.secrets\""));
        assert!(unit.contains("WantedBy=default.target"));
    }
}
