use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use schemars::JsonSchema;
use secrecy::ExposeSecret;
use secrets_audit::{AuditDecision, AuditLog, NewAuditEvent};
use secrets_policy::evaluate_render;
use secrets_registry::{LeaseRecord, SecretMeta};
use secrets_scrubber::Scrubber;
use secrets_store::SecretStore;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::ProxyError;
use crate::broker::CallerContext;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RenderExecRequest {
    pub template_path: String,
    pub as_env: String,
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RenderExecResponse {
    pub exit_code: i32,
    pub secrets_used: Vec<String>,
    pub stdout: String,
    pub stderr: String,
    pub scrubbed_count: usize,
    pub warnings: Vec<String>,
    pub latency_ms: u64,
}

/// Extracts all unique `{{secret:KEY}}` names referenced inside a template string.
pub fn extract_template_secrets(template: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{secret:") {
        let after = &rest[start + "{{secret:".len()..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let key = after[..end].trim();
        if !key.is_empty() && !keys.iter().any(|k| k == key) {
            keys.push(key.to_string());
        }
        rest = &after[end + 2..];
    }
    keys
}

/// Renders a template containing `{{secret:KEY}}` markers into an ephemeral `0600` temp file
/// that is unlinked automatically when the returned `NamedTempFile` is dropped.
pub fn render_to_ephemeral_file(
    template_path: &Path,
    metas: &BTreeMap<String, SecretMeta>,
    store: &SecretStore,
    lease: Option<&LeaseRecord>,
    panic_locked: bool,
) -> Result<(NamedTempFile, Vec<String>), ProxyError> {
    let template = std::fs::read_to_string(template_path)?;
    let keys = extract_template_secrets(&template);

    let mut rendered = template;
    for key in &keys {
        let meta = metas
            .get(key)
            .ok_or_else(|| ProxyError::SecretNotFound(key.clone()))?;
        let decision = evaluate_render(meta, lease, panic_locked);
        if !decision.allowed {
            return Err(ProxyError::PolicyDenied(decision.reason));
        }
        let secret = store
            .get(key)
            .ok_or_else(|| ProxyError::SecretNotFound(key.clone()))?;
        let placeholder = format!("{{{{secret:{key}}}}}");
        rendered = rendered.replace(&placeholder, secret.expose_secret());
    }

    let mut tmp = create_secure_tempfile()?;
    tmp.write_all(rendered.as_bytes())?;
    tmp.flush()?;
    Ok((tmp, keys))
}

/// Renders a template into an ephemeral `0600` file, runs the requested command with `as_env`
/// pointing to that file, scrubs stdout/stderr, unlinks the temp file on exit, and records audit entries.
#[allow(clippy::too_many_arguments)]
pub async fn run_rendered_exec(
    req: &RenderExecRequest,
    metas: &BTreeMap<String, SecretMeta>,
    store: &SecretStore,
    scrubber: &Scrubber,
    audit: &AuditLog,
    lease: Option<&LeaseRecord>,
    panic_locked: bool,
    caller: &CallerContext,
) -> Result<RenderExecResponse, ProxyError> {
    let started = Instant::now();
    if req.command.is_empty() {
        return Err(ProxyError::InvalidRequest(
            "command must not be empty".into(),
        ));
    }
    if req.as_env.trim().is_empty() {
        return Err(ProxyError::InvalidRequest(
            "as_env must not be empty".into(),
        ));
    }

    let tpl_path = {
        let raw = PathBuf::from(&req.template_path);
        if raw.is_relative() {
            if let Some(ref cwd) = req.cwd {
                Path::new(cwd).join(raw)
            } else {
                raw
            }
        } else {
            raw
        }
    };

    let template = std::fs::read_to_string(&tpl_path)?;
    let keys = extract_template_secrets(&template);
    let program = &req.command[0];
    let args = &req.command[1..];

    let mut warnings = Vec::new();
    let mut rendered = template;
    for key in &keys {
        let meta = metas
            .get(key)
            .ok_or_else(|| ProxyError::SecretNotFound(key.clone()))?;
        let decision = evaluate_render(meta, lease, panic_locked);
        if !decision.allowed {
            let _ = audit.record(NewAuditEvent {
                session_id: caller.session_id.clone(),
                caller: caller.caller.clone(),
                pid: caller.pid,
                secret_id: Some(key.clone()),
                action: "render".into(),
                target_host: None,
                method: Some(program.clone()),
                path: Some(tpl_path.to_string_lossy().into_owned()),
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
        let secret = store
            .get(key)
            .ok_or_else(|| ProxyError::SecretNotFound(key.clone()))?;
        let placeholder = format!("{{{{secret:{key}}}}}");
        rendered = rendered.replace(&placeholder, secret.expose_secret());
    }

    let mut tmp = create_secure_tempfile()?;
    tmp.write_all(rendered.as_bytes())?;
    tmp.flush()?;

    let mut cmd = Command::new(program);
    cmd.args(args)
        .env(&req.as_env, tmp.path())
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

    let mut child = cmd
        .spawn()
        .map_err(|e| ProxyError::Exec(format!("failed to spawn '{program}': {e}")))?;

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
            drop(tmp);
            return Err(ProxyError::Exec(format!(
                "command '{program}' timed out after {}s",
                timeout.as_secs()
            )));
        }
    };

    drop(tmp);

    let raw_stdout = stdout_task.await.unwrap_or_default();
    let raw_stderr = stderr_task.await.unwrap_or_default();
    let scrubbed_out = scrubber.scrub_text(&String::from_utf8_lossy(&raw_stdout));
    let scrubbed_err = scrubber.scrub_text(&String::from_utf8_lossy(&raw_stderr));
    let total_scrubs = scrubbed_out.count + scrubbed_err.count;
    let exit_code = status.code().unwrap_or(-1);
    let latency_ms = started.elapsed().as_millis() as u64;

    if keys.is_empty() {
        let _ = audit.record(NewAuditEvent {
            session_id: caller.session_id.clone(),
            caller: caller.caller.clone(),
            pid: caller.pid,
            secret_id: None,
            action: "render".into(),
            target_host: None,
            method: Some(program.clone()),
            path: Some(tpl_path.to_string_lossy().into_owned()),
            decision: AuditDecision::Allow,
            reason: format!("rendered template (0 secrets), exit_code={exit_code}"),
            status_code: None,
            scrubbed_count: total_scrubs,
            latency_ms,
        });
    } else {
        for key in &keys {
            let _ = audit.record(NewAuditEvent {
                session_id: caller.session_id.clone(),
                caller: caller.caller.clone(),
                pid: caller.pid,
                secret_id: Some(key.clone()),
                action: "render".into(),
                target_host: None,
                method: Some(program.clone()),
                path: Some(tpl_path.to_string_lossy().into_owned()),
                decision: AuditDecision::Allow,
                reason: format!("rendered ephemeral template, exit_code={exit_code}"),
                status_code: None,
                scrubbed_count: total_scrubs,
                latency_ms,
            });
        }
    }

    Ok(RenderExecResponse {
        exit_code,
        secrets_used: keys,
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
    let perms = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(tmp.path(), perms)?;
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

    #[test]
    fn should_render_template_into_ephemeral_0600_file_and_delete_on_drop() {
        let dir = TempDir::new().unwrap();
        let tpl = dir.path().join(".npmrc.tpl");
        std::fs::write(
            &tpl,
            "//registry.npmjs.org/:_authToken={{secret:NPM_TOKEN}}\n",
        )
        .unwrap();

        let store = SecretStore::load(dir.path().join(".secrets")).unwrap();
        store
            .set("NPM_TOKEN", SecretString::from("npm_test_token_12345"))
            .unwrap();

        let mut metas = BTreeMap::new();
        metas.insert("NPM_TOKEN".into(), infer_secret_meta("NPM_TOKEN"));

        let (tmp, keys) = render_to_ephemeral_file(&tpl, &metas, &store, None, false).unwrap();
        assert_eq!(keys, vec!["NPM_TOKEN"]);
        let path = tmp.path().to_path_buf();
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            content,
            "//registry.npmjs.org/:_authToken=npm_test_token_12345\n"
        );
        drop(tmp);
        assert!(!path.exists());
    }
}
