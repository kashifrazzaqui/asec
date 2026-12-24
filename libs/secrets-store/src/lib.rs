use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid secret key name '{0}': must match [A-Za-z_][A-Za-z0-9_]*")]
    InvalidKeyName(String),
    #[error("secret value must not contain NUL bytes")]
    InvalidValue,
    #[error("duplicate secret key '{0}' in batch")]
    DuplicateKey(String),
    #[error("operation '{0}' is not supported on an in-memory secret store")]
    UnsupportedInMemory(&'static str),
    #[error("I/O error accessing secrets file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("watcher error: {0}")]
    Watch(#[from] notify::Error),
}

#[derive(Debug, Clone)]
enum FileLine {
    Raw(String),
    Entry { key: String, exported: bool },
}

#[derive(Clone)]
struct StoreInner {
    lines: Vec<FileLine>,
    values: BTreeMap<String, SecretString>,
}

#[derive(Debug, Clone)]
enum StoreBackend {
    File(PathBuf),
    Memory,
}

const IN_MEMORY_PATH_STR: &str = ":memory:";

/// Thread-safe, zeroized store backed either by a POSIX `~/.secrets` file or strictly RAM.
#[derive(Clone)]
pub struct SecretStore {
    backend: StoreBackend,
    inner: Arc<RwLock<StoreInner>>,
}

pub struct WatcherHandle {
    _watcher: RecommendedWatcher,
}

pub fn validate_key_name(key: &str) -> Result<(), StoreError> {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return Err(StoreError::InvalidKeyName(key.to_string()));
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(StoreError::InvalidKeyName(key.to_string()));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(StoreError::InvalidKeyName(key.to_string()));
    }
    Ok(())
}

impl SecretStore {
    pub fn load(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        let inner = parse_file(&path)?;
        Ok(Self {
            backend: StoreBackend::File(path),
            inner: Arc::new(RwLock::new(inner)),
        })
    }

    /// Creates a strictly RAM-only secret store with zero disk I/O.
    /// Dropped or removed values are zeroized via `secrecy::SecretString`.
    pub fn in_memory() -> Self {
        Self {
            backend: StoreBackend::Memory,
            inner: Arc::new(RwLock::new(StoreInner {
                lines: Vec::new(),
                values: BTreeMap::new(),
            })),
        }
    }

    pub fn is_in_memory(&self) -> bool {
        matches!(self.backend, StoreBackend::Memory)
    }

    pub fn file_path(&self) -> Option<&Path> {
        match &self.backend {
            StoreBackend::File(path) => Some(path.as_path()),
            StoreBackend::Memory => None,
        }
    }

    pub fn path(&self) -> &Path {
        match &self.backend {
            StoreBackend::File(path) => path.as_path(),
            StoreBackend::Memory => Path::new(IN_MEMORY_PATH_STR),
        }
    }

    pub fn reload(&self) -> Result<(), StoreError> {
        let StoreBackend::File(ref path) = self.backend else {
            return Ok(());
        };
        // Hold the write lock across disk read so a delayed file-watcher reload can never
        // read an older file snapshot and overwrite a newer `set()` / `remove()` in memory.
        let mut guard = self
            .inner
            .write()
            .expect("secrets-store write lock poisoned");
        let parsed = parse_file(path)?;
        *guard = parsed;
        Ok(())
    }

    pub fn keys(&self) -> Vec<String> {
        let guard = self.inner.read().expect("secrets-store read lock poisoned");
        guard.values.keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        let guard = self.inner.read().expect("secrets-store read lock poisoned");
        guard.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains(&self, key: &str) -> bool {
        let guard = self.inner.read().expect("secrets-store read lock poisoned");
        guard.values.contains_key(key)
    }

    pub fn get(&self, key: &str) -> Option<SecretString> {
        let guard = self.inner.read().expect("secrets-store read lock poisoned");
        guard.values.get(key).cloned()
    }

    /// Returns a non-reversible 8-hex-char fingerprint for debugging/change tracking.
    pub fn fingerprint(&self, key: &str) -> Option<String> {
        let guard = self.inner.read().expect("secrets-store read lock poisoned");
        let val = guard.values.get(key)?;
        let mut hasher = Sha256::new();
        hasher.update(key.as_bytes());
        hasher.update(b":");
        hasher.update(val.expose_secret().as_bytes());
        let digest = hex::encode(hasher.finalize());
        Some(digest[..8].to_string())
    }

    /// Snapshot of all `(key, secret)` pairs strictly for building output scrubbers / leak scanners.
    pub fn all_for_scrubbing(&self) -> Vec<(String, SecretString)> {
        let guard = self.inner.read().expect("secrets-store read lock poisoned");
        guard
            .values
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Sets or updates a key. When file-backed, writes `~/.secrets` atomically with `0600` permissions
    /// and rolls back the in-memory state if the disk write fails.
    pub fn set(&self, key: &str, value: SecretString) -> Result<(), StoreError> {
        validate_key_name(key)?;
        if value.expose_secret().contains('\0') {
            return Err(StoreError::InvalidValue);
        }

        let mut guard = self
            .inner
            .write()
            .expect("secrets-store write lock poisoned");
        let prev = match &self.backend {
            StoreBackend::File(_) => Some(guard.clone()),
            StoreBackend::Memory => None,
        };
        let existed = guard.values.contains_key(key);
        guard.values.insert(key.to_string(), value);
        if !existed {
            guard.lines.push(FileLine::Entry {
                key: key.to_string(),
                exported: true,
            });
        }
        if let StoreBackend::File(ref path) = self.backend
            && let Err(err) = write_atomic(path, &guard)
        {
            if let Some(snapshot) = prev {
                *guard = snapshot;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Atomically sets a batch of `(key, value)` pairs. Validates every key, value, and uniqueness
    /// before mutating anything; on failure, the store remains completely unchanged.
    pub fn set_batch(&self, items: &[(String, SecretString)]) -> Result<(), StoreError> {
        let mut seen = std::collections::HashSet::with_capacity(items.len());
        for (key, value) in items {
            validate_key_name(key)?;
            if value.expose_secret().contains('\0') {
                return Err(StoreError::InvalidValue);
            }
            if !seen.insert(key.as_str()) {
                return Err(StoreError::DuplicateKey(key.clone()));
            }
        }
        if items.is_empty() {
            return Ok(());
        }

        let mut guard = self
            .inner
            .write()
            .expect("secrets-store write lock poisoned");
        let prev = match &self.backend {
            StoreBackend::File(_) => Some(guard.clone()),
            StoreBackend::Memory => None,
        };
        for (key, value) in items {
            let existed = guard.values.contains_key(key);
            guard.values.insert(key.clone(), value.clone());
            if !existed {
                guard.lines.push(FileLine::Entry {
                    key: key.clone(),
                    exported: true,
                });
            }
        }
        if let StoreBackend::File(ref path) = self.backend
            && let Err(err) = write_atomic(path, &guard)
        {
            if let Some(snapshot) = prev {
                *guard = snapshot;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Removes a key. When file-backed, writes `~/.secrets` atomically with `0600` permissions.
    pub fn remove(&self, key: &str) -> Result<bool, StoreError> {
        validate_key_name(key)?;
        let mut guard = self
            .inner
            .write()
            .expect("secrets-store write lock poisoned");
        if !guard.values.contains_key(key) {
            return Ok(false);
        }
        let prev = match &self.backend {
            StoreBackend::File(_) => Some(guard.clone()),
            StoreBackend::Memory => None,
        };
        guard.values.remove(key);
        guard
            .lines
            .retain(|line| !matches!(line, FileLine::Entry { key: k, .. } if k == key));
        if let StoreBackend::File(ref path) = self.backend
            && let Err(err) = write_atomic(path, &guard)
        {
            if let Some(snapshot) = prev {
                *guard = snapshot;
            }
            return Err(err);
        }
        Ok(true)
    }

    /// Removes multiple keys atomically, dropping and zeroizing each removed `SecretString`.
    /// Validates every key name up front. Returns the count of keys actually removed.
    pub fn remove_many(&self, keys: &[String]) -> Result<usize, StoreError> {
        for key in keys {
            validate_key_name(key)?;
        }
        if keys.is_empty() {
            return Ok(0);
        }
        let mut guard = self
            .inner
            .write()
            .expect("secrets-store write lock poisoned");
        let prev = match &self.backend {
            StoreBackend::File(_) => Some(guard.clone()),
            StoreBackend::Memory => None,
        };
        let mut removed = 0usize;
        for key in keys {
            if guard.values.remove(key).is_some() {
                removed += 1;
            }
        }
        if removed == 0 {
            return Ok(0);
        }
        guard
            .lines
            .retain(|line| !matches!(line, FileLine::Entry { key: k, .. } if keys.contains(k)));
        if let StoreBackend::File(ref path) = self.backend
            && let Err(err) = write_atomic(path, &guard)
        {
            if let Some(snapshot) = prev {
                *guard = snapshot;
            }
            return Err(err);
        }
        Ok(removed)
    }

    /// Removes all keys from the store, dropping and zeroizing all `SecretString` values.
    /// Returns the number of cleared secrets.
    pub fn clear(&self) -> Result<usize, StoreError> {
        let mut guard = self
            .inner
            .write()
            .expect("secrets-store write lock poisoned");
        let count = guard.values.len();
        if count == 0 {
            return Ok(0);
        }
        let prev = match &self.backend {
            StoreBackend::File(_) => Some(guard.clone()),
            StoreBackend::Memory => None,
        };
        guard.values.clear();
        guard
            .lines
            .retain(|line| !matches!(line, FileLine::Entry { .. }));
        if let StoreBackend::File(ref path) = self.backend
            && let Err(err) = write_atomic(path, &guard)
        {
            if let Some(snapshot) = prev {
                *guard = snapshot;
            }
            return Err(err);
        }
        Ok(count)
    }

    /// Checks whether the backing file has `0600` permissions (no group/other access).
    /// Always returns `Ok(true)` for strictly in-memory stores.
    #[cfg(unix)]
    pub fn file_permissions_ok(&self) -> Result<bool, StoreError> {
        use std::os::unix::fs::PermissionsExt;
        let StoreBackend::File(ref path) = self.backend else {
            return Ok(true);
        };
        if !path.exists() {
            return Ok(true);
        }
        let meta = fs::metadata(path).map_err(|source| StoreError::Io {
            path: path.clone(),
            source,
        })?;
        let mode = meta.permissions().mode() & 0o777;
        Ok(mode & 0o077 == 0)
    }

    #[cfg(not(unix))]
    pub fn file_permissions_ok(&self) -> Result<bool, StoreError> {
        Ok(true)
    }

    /// Watches the parent directory of `~/.secrets` so both in-place edits and atomic renames
    /// trigger an immediate live reload. Returns `UnsupportedInMemory` for in-memory stores.
    pub fn watch<F>(&self, on_reload: F) -> Result<WatcherHandle, StoreError>
    where
        F: Fn() + Send + Sync + 'static,
    {
        let StoreBackend::File(ref path) = self.backend else {
            return Err(StoreError::UnsupportedInMemory("watch"));
        };
        let store = self.clone();
        let target_name = path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_default();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();

        if !parent.exists() {
            fs::create_dir_all(&parent).map_err(|source| StoreError::Io {
                path: parent.clone(),
                source,
            })?;
        }

        let callback = Arc::new(on_reload);
        let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            if let Ok(event) = res {
                let touches_target = event
                    .paths
                    .iter()
                    .any(|p| p.file_name().map(|n| n == target_name).unwrap_or(false));
                if touches_target {
                    match store.reload() {
                        Ok(()) => {
                            tracing::info!(path = %store.path().display(), "reloaded secrets file");
                            callback();
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "failed to reload secrets file");
                        }
                    }
                }
            }
        })?;

        watcher.watch(&parent, RecursiveMode::NonRecursive)?;
        Ok(WatcherHandle { _watcher: watcher })
    }
}

fn parse_file(path: &Path) -> Result<StoreInner, StoreError> {
    if !path.exists() {
        return Ok(StoreInner {
            lines: Vec::new(),
            values: BTreeMap::new(),
        });
    }
    let content = fs::read_to_string(path).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let mut lines = Vec::new();
    let mut values = BTreeMap::new();

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            lines.push(FileLine::Raw(raw_line.to_string()));
            continue;
        }

        let (exported, rest) = if let Some(after) = trimmed.strip_prefix("export ") {
            (true, after.trim_start())
        } else {
            (false, trimmed)
        };

        if let Some((key_part, val_part)) = rest.split_once('=') {
            let key = key_part.trim();
            if validate_key_name(key).is_ok() {
                let parsed_val = unquote_shell_value(val_part.trim());
                let already_present = values.contains_key(key);
                values.insert(key.to_string(), SecretString::from(parsed_val));
                if !already_present {
                    lines.push(FileLine::Entry {
                        key: key.to_string(),
                        exported,
                    });
                }
                continue;
            }
        }

        lines.push(FileLine::Raw(raw_line.to_string()));
    }

    Ok(StoreInner { lines, values })
}

fn unquote_shell_value(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        return raw[1..raw.len() - 1].to_string();
    }
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('$') => out.push('$'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    raw.to_string()
}

fn format_shell_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for c in val.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn write_atomic(path: &Path, inner: &StoreInner) -> Result<(), StoreError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|source| StoreError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(".secrets");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let mut file = create_secure_file(&tmp_path)?;

    for line in &inner.lines {
        match line {
            FileLine::Raw(raw) => {
                writeln!(file, "{raw}").map_err(|source| StoreError::Io {
                    path: tmp_path.clone(),
                    source,
                })?;
            }
            FileLine::Entry { key, exported } => {
                if let Some(secret) = inner.values.get(key) {
                    let prefix = if *exported { "export " } else { "" };
                    let formatted = format_shell_value(secret.expose_secret());
                    writeln!(file, "{prefix}{key}={formatted}").map_err(|source| {
                        StoreError::Io {
                            path: tmp_path.clone(),
                            source,
                        }
                    })?;
                }
            }
        }
    }

    file.sync_all().map_err(|source| StoreError::Io {
        path: tmp_path.clone(),
        source,
    })?;
    drop(file);

    fs::rename(&tmp_path, path).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

#[cfg(unix)]
fn create_secure_file(path: &Path) -> Result<File, StoreError> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| StoreError::Io {
            path: path.to_path_buf(),
            source,
        })
}

#[cfg(not(unix))]
fn create_secure_file(path: &Path) -> Result<File, StoreError> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|source| StoreError::Io {
            path: path.to_path_buf(),
            source,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn should_parse_export_and_quoted_lines_when_loading_secrets_file() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join(".secrets");
        fs::write(
            &file,
            "# API keys\nexport OPENAI_API_KEY=\"sk-test-12345\"\nexport SINGLE='a$b\\c'\nPLAIN_KEY=raw_val\n",
        )
        .unwrap();

        let store = SecretStore::load(&file).unwrap();
        assert_eq!(store.len(), 3);
        assert_eq!(
            store.get("OPENAI_API_KEY").unwrap().expose_secret(),
            "sk-test-12345"
        );
        assert_eq!(store.get("SINGLE").unwrap().expose_secret(), "a$b\\c");
        assert_eq!(store.get("PLAIN_KEY").unwrap().expose_secret(), "raw_val");
        assert_eq!(store.fingerprint("OPENAI_API_KEY").unwrap().len(), 8);
    }

    #[test]
    fn should_preserve_comments_and_order_when_updating_and_removing_key() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join(".secrets");
        fs::write(
            &file,
            "# header comment\nexport ALPHA=\"one\"\nexport BETA=\"two\"\n",
        )
        .unwrap();

        let store = SecretStore::load(&file).unwrap();
        store
            .set("ALPHA", SecretString::from("updated$val"))
            .unwrap();
        store.set("GAMMA", SecretString::from("three")).unwrap();
        assert!(store.remove("BETA").unwrap());
        assert!(!store.remove("NONEXISTENT").unwrap());

        let reloaded = SecretStore::load(&file).unwrap();
        assert_eq!(reloaded.keys(), vec!["ALPHA", "GAMMA"]);
        assert_eq!(
            reloaded.get("ALPHA").unwrap().expose_secret(),
            "updated$val"
        );
        assert_eq!(reloaded.get("GAMMA").unwrap().expose_secret(), "three");

        let raw = fs::read_to_string(&file).unwrap();
        assert!(raw.starts_with("# header comment\n"));
        assert!(store.file_permissions_ok().unwrap());
    }

    #[test]
    fn should_reject_invalid_key_names_when_setting_secret() {
        let dir = TempDir::new().unwrap();
        let store = SecretStore::load(dir.path().join(".secrets")).unwrap();

        assert!(store.set("123BAD", SecretString::from("v")).is_err());
        assert!(store.set("BAD-KEY", SecretString::from("v")).is_err());
        assert!(store.set("", SecretString::from("v")).is_err());
        assert!(store.set("GOOD_KEY", SecretString::from("a\0b")).is_err());
    }

    #[test]
    fn should_redact_debug_output_when_formatting_secret_values() {
        let secret = SecretString::from("super-secret-token-xyz");
        let debug = format!("{secret:?}");
        assert!(!debug.contains("super-secret-token-xyz"));
    }

    #[test]
    fn should_preserve_latest_value_under_concurrent_set_and_reload() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join(".secrets");
        let store = SecretStore::load(&file).unwrap();
        store.set("KEY", SecretString::from("v0")).unwrap();

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = stop.clone();
        let store_bg = store.clone();
        let reloader = std::thread::spawn(move || {
            while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = store_bg.reload();
            }
        });

        for i in 1..=50 {
            let val = format!("v{i}");
            store.set("KEY", SecretString::from(val.clone())).unwrap();
            assert_eq!(store.get("KEY").unwrap().expose_secret(), val);
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        reloader.join().unwrap();
        assert_eq!(store.get("KEY").unwrap().expose_secret(), "v50");
    }

    #[test]
    fn should_operate_strictly_in_ram_when_constructed_in_memory() {
        let store = SecretStore::in_memory();
        assert!(store.is_in_memory());
        assert!(store.file_path().is_none());
        assert_eq!(store.path(), Path::new(":memory:"));
        assert!(store.file_permissions_ok().unwrap());
        assert!(matches!(
            store.watch(|| {}),
            Err(StoreError::UnsupportedInMemory("watch"))
        ));

        store
            .set_batch(&[
                ("OPENAI_API_KEY".into(), SecretString::from("sk-one")),
                ("ANTHROPIC_API_KEY".into(), SecretString::from("sk-two")),
            ])
            .unwrap();
        assert_eq!(store.len(), 2);
        // reload() is a safe no-op that preserves RAM values.
        store.reload().unwrap();
        assert_eq!(
            store.get("OPENAI_API_KEY").unwrap().expose_secret(),
            "sk-one"
        );

        let removed = store
            .remove_many(&["OPENAI_API_KEY".into(), "MISSING_KEY".into()])
            .unwrap();
        assert_eq!(removed, 1);
        assert!(!store.contains("OPENAI_API_KEY"));
        assert!(store.contains("ANTHROPIC_API_KEY"));

        assert_eq!(store.clear().unwrap(), 1);
        assert!(store.is_empty());
    }

    #[test]
    fn should_leave_store_unchanged_when_set_batch_contains_invalid_or_duplicate_key() {
        let store = SecretStore::in_memory();
        store
            .set("EXISTING", SecretString::from("keep-me"))
            .unwrap();

        // Invalid key in second item must not commit first item.
        let err = store.set_batch(&[
            ("VALID_NEW".into(), SecretString::from("val-1")),
            ("BAD-KEY".into(), SecretString::from("val-2")),
        ]);
        assert!(matches!(err, Err(StoreError::InvalidKeyName(_))));
        assert!(!store.contains("VALID_NEW"));
        assert_eq!(store.len(), 1);

        // NUL byte in value must not commit earlier item.
        let err = store.set_batch(&[
            ("VALID_NEW".into(), SecretString::from("val-1")),
            ("OTHER_KEY".into(), SecretString::from("bad\0val")),
        ]);
        assert!(matches!(err, Err(StoreError::InvalidValue)));
        assert!(!store.contains("VALID_NEW"));

        // Duplicate key in batch must be rejected cleanly.
        let err = store.set_batch(&[
            ("DUP_KEY".into(), SecretString::from("v1")),
            ("DUP_KEY".into(), SecretString::from("v2")),
        ]);
        assert!(matches!(err, Err(StoreError::DuplicateKey(_))));
        assert!(!store.contains("DUP_KEY"));
        assert_eq!(store.get("EXISTING").unwrap().expose_secret(), "keep-me");
    }
}
