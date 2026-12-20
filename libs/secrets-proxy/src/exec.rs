use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use chrono::Duration as ChronoDuration;
use schemars::JsonSchema;
use secrecy::{ExposeSecret, SecretString};
use secrets_audit::{AuditDecision, AuditLog, NewAuditEvent};
use secrets_policy::evaluate_exec;
use secrets_registry::{ExecMode, LeaseRecord, SecretMeta};
use secrets_scrubber::Scrubber;
use secrets_store::SecretStore;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::ProxyError;
use crate::broker::CallerContext;
use crate::mitm::PlaceholderTable;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExecRequest {
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Optional named profile from registry.toml (expanded and enforced server-side by the daemon).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Optional explicit mapping from target env var name -> secret ID.
    #[serde(default)]
    pub env_map: BTreeMap<String, String>,
    #[serde(default)]
    pub mode: ExecMode,
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExecResponse {
    pub exit_code: i32,
    pub effective_mode: ExecMode,
    pub stdout: String,
    pub stderr: String,
    pub scrubbed_count: usize,
    pub warnings: Vec<String>,
    pub latency_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ProxyEnvEndpoints {
    pub http_api_base: String,
    pub mitm_proxy_url: String,
    pub ca_bundle_path: PathBuf,
}

/// Runs a subprocess with scoped secret injection (placeholder proxy mode by default for
/// HTTP-bound secrets, or smooth `env` / `file` / `fd` injection) and scrubbed stdout/stderr.
#[allow(clippy::too_many_arguments)]
pub async fn run_scoped_exec(
    req: &ExecRequest,
    metas: &BTreeMap<String, SecretMeta>,
    store: &SecretStore,
    scrubber: &Scrubber,
    audit: &AuditLog,
    placeholders: &PlaceholderTable,
    proxy_endpoints: Option<&ProxyEnvEndpoints>,
    lease: Option<&LeaseRecord>,
    panic_locked: bool,
    caller: &CallerContext,
) -> Result<ExecResponse, ProxyError> {
    let started = Instant::now();
    if req.command.is_empty() {
        return Err(ProxyError::InvalidRequest(
            "command must not be empty".into(),
        ));
    }
    let program = &req.command[0];
    let args = &req.command[1..];

    // Collect all `(env_var_name, secret_id)` bindings.
    let mut bindings: Vec<(String, String)> = Vec::new();
    for sid in &req.secrets {
        if !bindings.iter().any(|(e, _)| e == sid) {
            bindings.push((sid.clone(), sid.clone()));
        }
    }
    for (env_name, sid) in &req.env_map {
        bindings.retain(|(e, _)| e != env_name);
        bindings.push((env_name.clone(), sid.clone()));
    }

    // Resolve ExecMode::Auto -> Proxy if proxy endpoints exist and every secret has allowed_hosts.
    let effective_mode = match req.mode {
        ExecMode::Auto => {
            let all_http_bound = !bindings.is_empty()
                && proxy_endpoints.is_some()
                && bindings.iter().all(|(_, sid)| {
                    metas
                        .get(sid)
                        .map(|m| {
                            !m.binding.allowed_hosts.is_empty()
                                && m.binding.default_exec_mode != ExecMode::Env
                        })
                        .unwrap_or(false)
                });
            if all_http_bound {
                ExecMode::Proxy
            } else {
                ExecMode::Env
            }
        }
        other => other,
    };

    let mut warnings = Vec::new();
    for (_, sid) in &bindings {
        let meta = metas
            .get(sid)
            .ok_or_else(|| ProxyError::SecretNotFound(sid.clone()))?;
        let decision = evaluate_exec(meta, lease, panic_locked, effective_mode, program);
        if !decision.allowed {
            let _ = audit.record(NewAuditEvent {
                session_id: caller.session_id.clone(),
                caller: caller.caller.clone(),
                pid: caller.pid,
                secret_id: Some(sid.clone()),
                action: match effective_mode {
                    ExecMode::Proxy => "exec_proxy".into(),
                    _ => "exec_env".into(),
                },
                target_host: None,
                method: Some(program.clone()),
                path: None,
                decision: AuditDecision::Deny,
                reason: decision.reason.clone(),
                status_code: None,
                scrubbed_count: 0,
                latency_ms: started.elapsed().as_millis() as u64,
            });
            return Err(ProxyError::PolicyDenied(decision.reason));
        }
        if let Some(w) = decision.warning {
            warnings.push(w);
        }
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if req.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });

    if let Some(ref cwd) = req.cwd {
        cmd.current_dir(cwd);
    }

    // Keep ephemeral files and pipe readers alive until child finishes / spawns.
    let mut temp_files: Vec<NamedTempFile> = Vec::new();
    #[cfg(unix)]
    let mut pipe_readers: Vec<std::io::PipeReader> = Vec::new();
    #[cfg(unix)]
    let mut deferred_writers: Vec<(std::io::PipeWriter, SecretString)> = Vec::new();

    match effective_mode {
        ExecMode::Proxy => {
            let ep = proxy_endpoints.ok_or_else(|| {
                ProxyError::InvalidRequest("proxy mode requires active proxy endpoints".into())
            })?;
            cmd.env("HTTPS_PROXY", &ep.mitm_proxy_url);
            cmd.env("HTTP_PROXY", &ep.mitm_proxy_url);
            cmd.env("SSL_CERT_FILE", &ep.ca_bundle_path);
            cmd.env("REQUESTS_CA_BUNDLE", &ep.ca_bundle_path);
            cmd.env("NODE_EXTRA_CA_CERTS", &ep.ca_bundle_path);
            cmd.env("CURL_CA_BUNDLE", &ep.ca_bundle_path);

            for (env_name, sid) in &bindings {
                let meta = &metas[sid];
                let ph = placeholders.mint(
                    sid,
                    meta.binding.allowed_hosts.clone(),
                    caller.session_id.clone(),
                    caller.caller.clone(),
                    ChronoDuration::minutes(30),
                );
                cmd.env(env_name, &ph);
                if let Some(ref base_env) = meta.binding.base_url_env {
                    cmd.env(
                        base_env,
                        format!(
                            "{}/v1/proxy/{}",
                            ep.http_api_base.trim_end_matches('/'),
                            sid
                        ),
                    );
                }
            }
        }
        ExecMode::Env | ExecMode::Auto => {
            for (env_name, sid) in &bindings {
                let secret = store
                    .get(sid)
                    .ok_or_else(|| ProxyError::SecretNotFound(sid.clone()))?;
                cmd.env(env_name, secret.expose_secret());
            }
        }
        ExecMode::File => {
            for (env_name, sid) in &bindings {
                let secret = store
                    .get(sid)
                    .ok_or_else(|| ProxyError::SecretNotFound(sid.clone()))?;
                let mut tmp = create_secure_tempfile()?;
                tmp.write_all(secret.expose_secret().as_bytes())?;
                tmp.flush()?;
                let path_str = tmp.path().to_string_lossy().into_owned();
                cmd.env(format!("{env_name}_FILE"), &path_str);
                cmd.env(env_name, &path_str);
                temp_files.push(tmp);
            }
        }
        ExecMode::Fd => {
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                const INLINE_PIPE_LIMIT: usize = 16 * 1024;
                let mut inherited_fds: Vec<i32> = Vec::with_capacity(bindings.len());

                for (env_name, sid) in &bindings {
                    let secret = store
                        .get(sid)
                        .ok_or_else(|| ProxyError::SecretNotFound(sid.clone()))?;
                    let (reader, mut writer) = std::io::pipe()?;
                    let raw_bytes = secret.expose_secret().as_bytes();
                    if raw_bytes.len() <= INLINE_PIPE_LIMIT {
                        writer.write_all(raw_bytes)?;
                        drop(writer);
                    } else {
                        deferred_writers.push((writer, secret));
                    }
                    let fd = reader.as_raw_fd();
                    inherited_fds.push(fd);
                    cmd.env(format!("{env_name}_FD"), fd.to_string());
                    cmd.env(env_name, format!("/dev/fd/{fd}"));
                    pipe_readers.push(reader);
                }

                if !inherited_fds.is_empty() {
                    // Clear FD_CLOEXEC only inside the forked child right before exec so no
                    // concurrent thread or unrelated child in the daemon ever inherits these FDs.
                    unsafe {
                        cmd.pre_exec(move || {
                            for &fd in &inherited_fds {
                                let flags = libc::fcntl(fd, libc::F_GETFD);
                                if flags < 0 {
                                    return Err(std::io::Error::last_os_error());
                                }
                                if libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                                    return Err(std::io::Error::last_os_error());
                                }
                            }
                            Ok(())
                        });
                    }
                }
            }
            #[cfg(not(unix))]
            {
                return Err(ProxyError::Exec(
                    "`--mode fd` is only supported on Unix systems".into(),
                ));
            }
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| ProxyError::Exec(format!("failed to spawn '{program}': {e}")))?;

    // Close parent copies of pipe read ends immediately so only the child holds them,
    // and stream any oversized (>16 KiB) secrets into their pipe write ends asynchronously.
    #[cfg(unix)]
    {
        drop(pipe_readers);
        for (mut writer, secret) in deferred_writers {
            tokio::task::spawn_blocking(move || {
                let _ = writer.write_all(secret.expose_secret().as_bytes());
                drop(writer);
            });
        }
    }

    if let (Some(stdin_data), Some(mut child_stdin)) = (req.stdin.as_deref(), child.stdin.take()) {
        use tokio::io::AsyncWriteExt;
        let _ = child_stdin.write_all(stdin_data.as_bytes()).await;
        drop(child_stdin);
    }

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stdout_pipe {
            let _ = p.read_to_end(&mut buf).await;
        }
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stderr_pipe {
            let _ = p.read_to_end(&mut buf).await;
        }
        buf
    });

    let timeout = Duration::from_secs(req.timeout_secs.unwrap_or(120).clamp(1, 600));
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(res) => res.map_err(|e| ProxyError::Exec(format!("wait error: {e}")))?,
        Err(_) => {
            let _ = child.kill().await;
            return Err(ProxyError::Exec(format!(
                "command '{program}' timed out after {}s",
                timeout.as_secs()
            )));
        }
    };

    drop(temp_files);

    let raw_stdout = stdout_task.await.unwrap_or_default();
    let raw_stderr = stderr_task.await.unwrap_or_default();
    let scrubbed_out = scrubber.scrub_text(&String::from_utf8_lossy(&raw_stdout));
    let scrubbed_err = scrubber.scrub_text(&String::from_utf8_lossy(&raw_stderr));
    let total_scrubs = scrubbed_out.count + scrubbed_err.count;
    let exit_code = status.code().unwrap_or(-1);
    let latency_ms = started.elapsed().as_millis() as u64;

    for (_, sid) in &bindings {
        let _ = audit.record(NewAuditEvent {
            session_id: caller.session_id.clone(),
            caller: caller.caller.clone(),
            pid: caller.pid,
            secret_id: Some(sid.clone()),
            action: match effective_mode {
                ExecMode::Proxy => "exec_proxy".into(),
                _ => "exec_env".into(),
            },
            target_host: None,
            method: Some(program.clone()),
            path: None,
            decision: AuditDecision::Allow,
            reason: format!("exit_code={exit_code}"),
            status_code: None,
            scrubbed_count: total_scrubs,
            latency_ms,
        });
    }

    Ok(ExecResponse {
        exit_code,
        effective_mode,
        stdout: scrubbed_out.text,
        stderr: scrubbed_err.text,
        scrubbed_count: total_scrubs,
        warnings,
        latency_ms,
    })
}

#[cfg(unix)]
fn create_secure_tempfile() -> Result<NamedTempFile, ProxyError> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = NamedTempFile::new()?;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))?;
    Ok(tmp)
}

#[cfg(not(unix))]
fn create_secure_tempfile() -> Result<NamedTempFile, ProxyError> {
    Ok(NamedTempFile::new()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;
    use secrets_registry::infer_secret_meta;
    use tempfile::TempDir;

    #[tokio::test]
    async fn should_scrub_stdout_when_running_scoped_env_exec() {
        let dir = TempDir::new().unwrap();
        let store = SecretStore::load(dir.path().join(".secrets")).unwrap();
        let raw_db = "postgres://user:supersecretpass99@localhost/db";
        store
            .set("DATABASE_URL", SecretString::from(raw_db))
            .unwrap();
        let scrubber = Scrubber::from_secrets(&store.all_for_scrubbing());
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let placeholders = PlaceholderTable::new();

        let mut metas = BTreeMap::new();
        metas.insert("DATABASE_URL".into(), infer_secret_meta("DATABASE_URL"));

        let req = ExecRequest {
            secrets: vec!["DATABASE_URL".into()],
            profile: None,
            env_map: BTreeMap::new(),
            mode: ExecMode::Env,
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf 'len=%s val=%s' \"${#DATABASE_URL}\" \"$DATABASE_URL\"".into(),
            ],
            cwd: None,
            stdin: None,
            timeout_secs: Some(10),
        };
        let caller = CallerContext {
            session_id: "s1".into(),
            caller: "test".into(),
            pid: None,
        };
        let res = run_scoped_exec(
            &req,
            &metas,
            &store,
            &scrubber,
            &audit,
            &placeholders,
            None,
            None,
            false,
            &caller,
        )
        .await
        .unwrap();

        assert_eq!(res.exit_code, 0);
        assert!(res.stdout.contains(&format!("len={}", raw_db.len())));
        assert!(!res.stdout.contains(raw_db));
        assert!(res.stdout.contains("[REDACTED:DATABASE_URL]"));
        assert!(res.scrubbed_count >= 1);
    }

    #[tokio::test]
    async fn should_inject_placeholder_not_real_secret_in_auto_proxy_mode() {
        let dir = TempDir::new().unwrap();
        let store = SecretStore::load(dir.path().join(".secrets")).unwrap();
        let real_key = "sk-live-never-in-child-ram-8888";
        store
            .set("OPENAI_API_KEY", SecretString::from(real_key))
            .unwrap();
        let scrubber = Scrubber::from_secrets(&store.all_for_scrubbing());
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let placeholders = PlaceholderTable::new();

        let mut metas = BTreeMap::new();
        metas.insert("OPENAI_API_KEY".into(), infer_secret_meta("OPENAI_API_KEY"));

        let ep = ProxyEnvEndpoints {
            http_api_base: "http://127.0.0.1:8765".into(),
            mitm_proxy_url: "http://127.0.0.1:8766".into(),
            ca_bundle_path: dir.path().join("ca-bundle.pem"),
        };

        let req = ExecRequest {
            secrets: vec!["OPENAI_API_KEY".into()],
            profile: None,
            env_map: BTreeMap::new(),
            mode: ExecMode::Auto,
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf '%s|%s|%s' \"$OPENAI_API_KEY\" \"$OPENAI_BASE_URL\" \"$HTTPS_PROXY\""
                    .into(),
            ],
            cwd: None,
            stdin: None,
            timeout_secs: Some(10),
        };
        let caller = CallerContext {
            session_id: "s1".into(),
            caller: "test".into(),
            pid: None,
        };
        let res = run_scoped_exec(
            &req,
            &metas,
            &store,
            &scrubber,
            &audit,
            &placeholders,
            Some(&ep),
            None,
            false,
            &caller,
        )
        .await
        .unwrap();

        assert_eq!(res.exit_code, 0);
        assert_eq!(res.effective_mode, ExecMode::Proxy);
        assert!(res.stdout.starts_with("as_ph_"));
        assert!(!res.stdout.contains(real_key));
        assert!(
            res.stdout
                .contains("http://127.0.0.1:8765/v1/proxy/OPENAI_API_KEY")
        );
        assert!(res.stdout.contains("http://127.0.0.1:8766"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn should_pass_secret_via_in_memory_pipe_fd_without_disk_file_in_fd_mode() {
        let dir = TempDir::new().unwrap();
        let store = SecretStore::load(dir.path().join(".secrets")).unwrap();
        let secret_val = "fd-pipe-secret-never-on-disk-4444";
        store
            .set("DB_PASSWORD", SecretString::from(secret_val))
            .unwrap();
        let scrubber = Scrubber::from_secrets(&store.all_for_scrubbing());
        let audit = AuditLog::open(dir.path().join("audit.jsonl")).unwrap();
        let placeholders = PlaceholderTable::new();

        let mut metas = BTreeMap::new();
        metas.insert("DB_PASSWORD".into(), infer_secret_meta("DB_PASSWORD"));

        let req = ExecRequest {
            secrets: vec!["DB_PASSWORD".into()],
            profile: None,
            env_map: BTreeMap::new(),
            mode: ExecMode::Fd,
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "val=$(cat \"$DB_PASSWORD\"); printf 'path=%s|fd=%s|len=%s|echo=%s' \"$DB_PASSWORD\" \"$DB_PASSWORD_FD\" \"${#val}\" \"$val\""
                    .into(),
            ],
            cwd: None,
            stdin: None,
            timeout_secs: Some(10),
        };
        let caller = CallerContext {
            session_id: "s-fd".into(),
            caller: "test".into(),
            pid: None,
        };
        let res = run_scoped_exec(
            &req,
            &metas,
            &store,
            &scrubber,
            &audit,
            &placeholders,
            None,
            None,
            false,
            &caller,
        )
        .await
        .unwrap();

        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        assert_eq!(res.effective_mode, ExecMode::Fd);
        assert!(
            res.stdout.starts_with("path=/dev/fd/"),
            "expected /dev/fd path, got: {}",
            res.stdout
        );
        assert!(
            res.stdout.contains(&format!("|len={}|", secret_val.len())),
            "child did not read full secret from /dev/fd: {}",
            res.stdout
        );
        assert!(!res.stdout.contains(secret_val));
        assert!(res.stdout.contains("[REDACTED:DB_PASSWORD]"));
    }
}
