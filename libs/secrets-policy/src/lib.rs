use std::path::Path;

use glob::Pattern;
use schemars::JsonSchema;
use secrets_registry::{AccessMode, ExecMode, LeaseRecord, SecretMeta, SecretStatus};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

impl PolicyDecision {
    pub fn allow(reason: impl Into<String>, warning: Option<String>) -> Self {
        Self {
            allowed: true,
            reason: reason.into(),
            warning,
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            reason: reason.into(),
            warning: None,
        }
    }
}

/// Checks panic lock, lease scope, and secret lifecycle status.
/// Returns `Ok(warning)` if permitted, or `Err(PolicyDecision::deny(...))`.
fn check_common(
    meta: &SecretMeta,
    lease: Option<&LeaseRecord>,
    panic_locked: bool,
    mode: AccessMode,
) -> Result<Option<String>, PolicyDecision> {
    if panic_locked {
        return Err(PolicyDecision::deny(
            "daemon is locked by panic killswitch; run `asec daemon start` or unlock via admin",
        ));
    }

    if let Some(lease) = lease {
        if lease.revoked {
            return Err(PolicyDecision::deny(format!(
                "lease '{}' has been revoked",
                lease.id
            )));
        }
        if !lease.is_valid() {
            return Err(PolicyDecision::deny(format!(
                "lease '{}' has expired",
                lease.id
            )));
        }
        if !lease.secrets.is_empty() && !lease.secrets.iter().any(|s| s == &meta.id) {
            return Err(PolicyDecision::deny(format!(
                "secret '{}' is not included in lease '{}'",
                meta.id, lease.id
            )));
        }
        if !lease.allowed_modes.is_empty() && !lease.allowed_modes.contains(&mode) {
            return Err(PolicyDecision::deny(format!(
                "mode '{mode:?}' is not permitted by lease '{}'",
                lease.id
            )));
        }
    }

    if meta.is_expired() {
        return Err(PolicyDecision::deny(format!(
            "secret '{}' is expired; rotate it with `asec rotate {}`",
            meta.id, meta.id
        )));
    }

    match meta.lifecycle.status {
        SecretStatus::Active => Ok(None),
        SecretStatus::Deprecated => {
            let msg = match &meta.lifecycle.replaced_by {
                Some(new_id) => format!(
                    "secret '{}' is deprecated; migrate to '{}'",
                    meta.id, new_id
                ),
                None => format!("secret '{}' is deprecated", meta.id),
            };
            Ok(Some(msg))
        }
        SecretStatus::Disabled => Err(PolicyDecision::deny(format!(
            "secret '{}' is disabled; re-enable with `asec enable {}`",
            meta.id, meta.id
        ))),
        SecretStatus::Revoked => Err(PolicyDecision::deny(format!(
            "secret '{}' has been revoked",
            meta.id
        ))),
    }
}

pub fn evaluate_http(
    meta: &SecretMeta,
    lease: Option<&LeaseRecord>,
    panic_locked: bool,
    mode: AccessMode,
    host: &str,
    method: &str,
    path: &str,
) -> PolicyDecision {
    let warning = match check_common(meta, lease, panic_locked, mode) {
        Ok(w) => w,
        Err(denied) => return denied,
    };

    if meta.binding.allowed_hosts.is_empty() {
        return PolicyDecision::deny(format!(
            "secret '{}' has no allowed_hosts configured (fail-closed); run `asec policy allow-host {} {}`",
            meta.id,
            meta.id,
            strip_port(host)
        ));
    }

    if !host_matches_allowlist(host, &meta.binding.allowed_hosts) {
        return PolicyDecision::deny(format!(
            "host '{}' is not in allowed_hosts for '{}' ({})",
            strip_port(host),
            meta.id,
            meta.binding.allowed_hosts.join(", ")
        ));
    }

    if !meta.binding.allowed_methods.is_empty() {
        let m_upper = method.to_ascii_uppercase();
        if !meta
            .binding
            .allowed_methods
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&m_upper))
        {
            return PolicyDecision::deny(format!(
                "HTTP method '{}' is not allowed for '{}' (allowed: {})",
                m_upper,
                meta.id,
                meta.binding.allowed_methods.join(", ")
            ));
        }
    }

    if !meta.binding.allowed_paths.is_empty()
        && !path_matches_allowlist(path, &meta.binding.allowed_paths)
    {
        return PolicyDecision::deny(format!(
            "HTTP path '{}' does not match allowed_paths for '{}' ({})",
            path,
            meta.id,
            meta.binding.allowed_paths.join(", ")
        ));
    }

    PolicyDecision::allow(
        format!("allowed by policy for host '{}'", strip_port(host)),
        warning,
    )
}

pub fn evaluate_exec(
    meta: &SecretMeta,
    lease: Option<&LeaseRecord>,
    panic_locked: bool,
    effective_mode: ExecMode,
    command_bin: &str,
) -> PolicyDecision {
    let access_mode = match effective_mode {
        ExecMode::Proxy => AccessMode::ExecProxy,
        ExecMode::Auto | ExecMode::Env | ExecMode::File | ExecMode::Fd => AccessMode::ExecRaw,
    };
    let warning = match check_common(meta, lease, panic_locked, access_mode) {
        Ok(w) => w,
        Err(denied) => return denied,
    };

    if matches!(
        effective_mode,
        ExecMode::Env | ExecMode::File | ExecMode::Fd
    ) {
        if !meta.binding.allow_raw_exec {
            return PolicyDecision::deny(format!(
                "raw subprocess exec is disabled for '{}'; use proxy mode or enable with `asec policy set {} --allow-raw-exec true`",
                meta.id, meta.id
            ));
        }
        if !meta.binding.allowed_commands.is_empty() {
            let basename = Path::new(command_bin)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(command_bin);
            if !meta
                .binding
                .allowed_commands
                .iter()
                .any(|c| c == basename || c == command_bin)
            {
                return PolicyDecision::deny(format!(
                    "command '{}' is not in allowed_commands for '{}' ({})",
                    basename,
                    meta.id,
                    meta.binding.allowed_commands.join(", ")
                ));
            }
        }
    }

    PolicyDecision::allow("exec permitted by policy", warning)
}

pub fn evaluate_sign(
    meta: &SecretMeta,
    lease: Option<&LeaseRecord>,
    panic_locked: bool,
) -> PolicyDecision {
    match check_common(meta, lease, panic_locked, AccessMode::Sign) {
        Ok(w) => PolicyDecision::allow("sign permitted by policy", w),
        Err(denied) => denied,
    }
}

pub fn evaluate_render(
    meta: &SecretMeta,
    lease: Option<&LeaseRecord>,
    panic_locked: bool,
) -> PolicyDecision {
    let warning = match check_common(meta, lease, panic_locked, AccessMode::Render) {
        Ok(w) => w,
        Err(denied) => return denied,
    };
    if !meta.binding.allow_raw_exec {
        return PolicyDecision::deny(format!(
            "template rendering is disabled for '{}' because allow_raw_exec is false",
            meta.id
        ));
    }
    PolicyDecision::allow("render permitted by policy", warning)
}

pub fn evaluate_check(
    meta: &SecretMeta,
    lease: Option<&LeaseRecord>,
    panic_locked: bool,
) -> PolicyDecision {
    match check_common(meta, lease, panic_locked, AccessMode::Check) {
        Ok(w) => PolicyDecision::allow("healthcheck permitted", w),
        Err(denied) => denied,
    }
}

pub fn strip_port(host: &str) -> &str {
    // Handle IPv6 bracketed `[::1]:8080`, unbracketed IPv6 `::1` / `fdaa:0:1::3`, or `host:443`.
    if let Some(rest) = host.strip_prefix('[')
        && let Some((ip, _)) = rest.split_once(']')
    {
        return ip;
    }
    if host.matches(':').count() == 1 {
        return host.split_once(':').map(|(h, _)| h).unwrap_or(host);
    }
    host
}

pub fn host_matches_allowlist(host: &str, allowlist: &[String]) -> bool {
    let h = strip_port(host).to_ascii_lowercase();
    allowlist.iter().any(|pattern| {
        let p = strip_port(pattern).to_ascii_lowercase();
        if let Some(suffix) = p.strip_prefix("*.") {
            h.ends_with(&format!(".{suffix}")) && h.len() > suffix.len() + 1
        } else {
            h == p
        }
    })
}

fn path_matches_allowlist(path: &str, allowlist: &[String]) -> bool {
    let clean = path.split('?').next().unwrap_or(path);
    allowlist.iter().any(|pat| {
        Pattern::new(pat)
            .map(|compiled| compiled.matches(clean))
            .unwrap_or(false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrets_registry::infer_secret_meta;

    #[test]
    fn should_enforce_fail_closed_host_method_and_path_allowlists() {
        let mut meta = infer_secret_meta("OPENAI_API_KEY");
        meta.binding.allowed_methods = vec!["GET".into(), "POST".into()];
        meta.binding.allowed_paths = vec!["/v1/*".into()];

        let ok = evaluate_http(
            &meta,
            None,
            false,
            AccessMode::Http,
            "api.openai.com:443",
            "GET",
            "/v1/models",
        );
        assert!(ok.allowed);

        let bad_host = evaluate_http(
            &meta,
            None,
            false,
            AccessMode::Http,
            "evil.example",
            "GET",
            "/v1/models",
        );
        assert!(!bad_host.allowed);

        let bad_method = evaluate_http(
            &meta,
            None,
            false,
            AccessMode::Http,
            "api.openai.com",
            "DELETE",
            "/v1/models",
        );
        assert!(!bad_method.allowed);

        let bad_path = evaluate_http(
            &meta,
            None,
            false,
            AccessMode::Http,
            "api.openai.com",
            "GET",
            "/admin/keys",
        );
        assert!(!bad_path.allowed);
    }

    #[test]
    fn should_match_wildcard_subdomains_without_matching_apex_or_suffix_spoof() {
        let list = vec!["*.sentry.io".to_string()];
        assert!(host_matches_allowlist("us.sentry.io", &list));
        assert!(host_matches_allowlist("a.b.sentry.io", &list));
        assert!(!host_matches_allowlist("sentry.io", &list));
        assert!(!host_matches_allowlist("evilsentry.io", &list));
    }

    #[test]
    fn should_preserve_unbracketed_and_bracketed_ipv6_in_strip_port() {
        assert_eq!(strip_port("api.openai.com:443"), "api.openai.com");
        assert_eq!(strip_port("[::1]:8765"), "::1");
        assert_eq!(strip_port("[fdaa:0:1::3]:8765"), "fdaa:0:1::3");
        assert_eq!(strip_port("::1"), "::1");
        assert_eq!(strip_port("fdaa:0:1::3"), "fdaa:0:1::3");
        assert!(host_matches_allowlist(
            "[fdaa:0:1::3]:8765",
            &["fdaa:0:1::3".into()]
        ));
    }

    #[test]
    fn should_deny_everything_when_panic_lock_is_active() {
        let meta = infer_secret_meta("OPENAI_API_KEY");
        let decision = evaluate_http(
            &meta,
            None,
            true,
            AccessMode::Http,
            "api.openai.com",
            "GET",
            "/v1/models",
        );
        assert!(!decision.allowed);
        assert!(decision.reason.contains("panic"));
    }

    #[test]
    fn should_warn_on_deprecated_secret_and_deny_disabled_secret() {
        let mut meta = infer_secret_meta("OPENAI_API_KEY");
        meta.lifecycle.status = SecretStatus::Deprecated;
        meta.lifecycle.replaced_by = Some("OPENAI_API_KEY_V2".into());

        let dep = evaluate_http(
            &meta,
            None,
            false,
            AccessMode::Http,
            "api.openai.com",
            "GET",
            "/v1/models",
        );
        assert!(dep.allowed);
        assert!(dep.warning.unwrap().contains("OPENAI_API_KEY_V2"));

        meta.lifecycle.status = SecretStatus::Disabled;
        let dis = evaluate_http(
            &meta,
            None,
            false,
            AccessMode::Http,
            "api.openai.com",
            "GET",
            "/v1/models",
        );
        assert!(!dis.allowed);
    }

    #[test]
    fn should_respect_allow_raw_exec_and_command_allowlist_when_evaluating_exec() {
        let mut meta = infer_secret_meta("DATABASE_URL");
        assert!(evaluate_exec(&meta, None, false, ExecMode::Env, "psql").allowed);

        meta.binding.allowed_commands = vec!["psql".into(), "pytest".into()];
        assert!(evaluate_exec(&meta, None, false, ExecMode::Env, "/usr/bin/psql").allowed);
        assert!(!evaluate_exec(&meta, None, false, ExecMode::Env, "python3").allowed);

        meta.binding.allow_raw_exec = false;
        assert!(!evaluate_exec(&meta, None, false, ExecMode::Env, "psql").allowed);
        assert!(evaluate_exec(&meta, None, false, ExecMode::Proxy, "python3").allowed);
    }
}
