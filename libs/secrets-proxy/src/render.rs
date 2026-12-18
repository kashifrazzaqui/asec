use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use secrecy::ExposeSecret;
use secrets_policy::evaluate_render;
use secrets_registry::{LeaseRecord, SecretMeta};
use secrets_store::SecretStore;
use tempfile::NamedTempFile;

use crate::ProxyError;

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
