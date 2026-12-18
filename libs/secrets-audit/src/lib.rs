use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("I/O error on audit log {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse audit entry at line {line}: {source}")]
    Parse {
        line: usize,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to serialize audit entry: {0}")]
    Serialize(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub prev_hash: String,
    pub entry_hash: String,
    pub session_id: String,
    pub caller: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<String>,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub decision: AuditDecision,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(default)]
    pub scrubbed_count: usize,
    #[serde(default)]
    pub latency_ms: u64,
}

#[derive(Debug, Clone)]
pub struct NewAuditEvent {
    pub session_id: String,
    pub caller: String,
    pub pid: Option<u32>,
    pub secret_id: Option<String>,
    pub action: String,
    pub target_host: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub decision: AuditDecision,
    pub reason: String,
    pub status_code: Option<u16>,
    pub scrubbed_count: usize,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    pub limit: usize,
    pub secret_id: Option<String>,
    pub session_id: Option<String>,
    pub denied_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ChainVerification {
    pub valid: bool,
    pub entries_checked: usize,
    pub first_invalid_seq: Option<u64>,
    pub detail: String,
}

struct AuditState {
    next_seq: u64,
    tip_hash: String,
}

#[derive(Clone)]
pub struct AuditLog {
    path: PathBuf,
    state: Arc<Mutex<AuditState>>,
}

impl AuditLog {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuditError> {
        let path = path.into();
        let mut next_seq = 1u64;
        let mut tip_hash = GENESIS_HASH.to_string();

        if path.exists() {
            let file = fs::File::open(&path).map_err(|source| AuditError::Io {
                path: path.clone(),
                source,
            })?;
            let reader = BufReader::new(file);
            for (idx, line_res) in reader.lines().enumerate() {
                let line = line_res.map_err(|source| AuditError::Io {
                    path: path.clone(),
                    source,
                })?;
                if line.trim().is_empty() {
                    continue;
                }
                let entry: AuditEntry =
                    serde_json::from_str(&line).map_err(|source| AuditError::Parse {
                        line: idx + 1,
                        source,
                    })?;
                next_seq = entry.seq + 1;
                tip_hash = entry.entry_hash;
            }
        }

        Ok(Self {
            path,
            state: Arc::new(Mutex::new(AuditState { next_seq, tip_hash })),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&self, event: NewAuditEvent) -> Result<AuditEntry, AuditError> {
        let mut guard = self.state.lock().expect("audit log lock poisoned");
        let seq = guard.next_seq;
        let prev_hash = guard.tip_hash.clone();
        let timestamp = Utc::now();

        let mut entry = AuditEntry {
            seq,
            timestamp,
            prev_hash: prev_hash.clone(),
            entry_hash: String::new(),
            session_id: event.session_id,
            caller: event.caller,
            pid: event.pid,
            secret_id: event.secret_id,
            action: event.action,
            target_host: event.target_host,
            method: event.method,
            path: event.path,
            decision: event.decision,
            reason: event.reason,
            status_code: event.status_code,
            scrubbed_count: event.scrubbed_count,
            latency_ms: event.latency_ms,
        };
        entry.entry_hash = compute_entry_hash(&entry);

        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty())
            && !parent.exists()
        {
            fs::create_dir_all(parent).map_err(|source| AuditError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let mut file = open_append_secure(&self.path)?;
        let line = serde_json::to_string(&entry)?;
        writeln!(file, "{line}").map_err(|source| AuditError::Io {
            path: self.path.clone(),
            source,
        })?;

        guard.next_seq = seq + 1;
        guard.tip_hash = entry.entry_hash.clone();
        Ok(entry)
    }

    pub fn query(&self, filter: &AuditFilter) -> Result<Vec<AuditEntry>, AuditError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = fs::File::open(&self.path).map_err(|source| AuditError::Io {
            path: self.path.clone(),
            source,
        })?;
        let reader = BufReader::new(file);
        let mut out = Vec::new();
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry =
                serde_json::from_str(&line).map_err(|source| AuditError::Parse {
                    line: idx + 1,
                    source,
                })?;
            if let Some(ref sid) = filter.secret_id
                && entry.secret_id.as_deref() != Some(sid.as_str())
            {
                continue;
            }
            if let Some(ref sess) = filter.session_id
                && &entry.session_id != sess
            {
                continue;
            }
            if filter.denied_only && entry.decision != AuditDecision::Deny {
                continue;
            }
            out.push(entry);
        }
        let limit = if filter.limit == 0 { 50 } else { filter.limit };
        if out.len() > limit {
            out = out.split_off(out.len() - limit);
        }
        Ok(out)
    }

    pub fn verify_chain(&self) -> Result<ChainVerification, AuditError> {
        if !self.path.exists() {
            return Ok(ChainVerification {
                valid: true,
                entries_checked: 0,
                first_invalid_seq: None,
                detail: "no audit entries recorded yet".into(),
            });
        }
        let file = fs::File::open(&self.path).map_err(|source| AuditError::Io {
            path: self.path.clone(),
            source,
        })?;
        let reader = BufReader::new(file);
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut checked = 0usize;

        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry =
                serde_json::from_str(&line).map_err(|source| AuditError::Parse {
                    line: idx + 1,
                    source,
                })?;
            checked += 1;
            if entry.prev_hash != expected_prev {
                return Ok(ChainVerification {
                    valid: false,
                    entries_checked: checked,
                    first_invalid_seq: Some(entry.seq),
                    detail: format!("broken prev_hash link at seq {}", entry.seq),
                });
            }
            let recomputed = compute_entry_hash(&entry);
            if entry.entry_hash != recomputed {
                return Ok(ChainVerification {
                    valid: false,
                    entries_checked: checked,
                    first_invalid_seq: Some(entry.seq),
                    detail: format!("tampered entry_hash at seq {}", entry.seq),
                });
            }
            expected_prev = entry.entry_hash;
        }

        Ok(ChainVerification {
            valid: true,
            entries_checked: checked,
            first_invalid_seq: None,
            detail: format!("verified {checked} chained audit entries"),
        })
    }
}

fn compute_entry_hash(entry: &AuditEntry) -> String {
    let mut hasher = Sha256::new();
    hasher.update(entry.seq.to_be_bytes());
    hasher.update(entry.timestamp.to_rfc3339().as_bytes());
    hasher.update(entry.prev_hash.as_bytes());
    hasher.update(entry.session_id.as_bytes());
    hasher.update(entry.caller.as_bytes());
    hasher.update(entry.secret_id.as_deref().unwrap_or("").as_bytes());
    hasher.update(entry.action.as_bytes());
    hasher.update(entry.target_host.as_deref().unwrap_or("").as_bytes());
    hasher.update(entry.method.as_deref().unwrap_or("").as_bytes());
    hasher.update(entry.path.as_deref().unwrap_or("").as_bytes());
    hasher.update(match entry.decision {
        AuditDecision::Allow => b"allow" as &[u8],
        AuditDecision::Deny => b"deny" as &[u8],
    });
    hasher.update(entry.reason.as_bytes());
    hasher.update(entry.status_code.unwrap_or(0).to_be_bytes());
    hasher.update((entry.scrubbed_count as u64).to_be_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(unix)]
fn open_append_secure(path: &Path) -> Result<fs::File, AuditError> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| AuditError::Io {
            path: path.to_path_buf(),
            source,
        })
}

#[cfg(not(unix))]
fn open_append_secure(path: &Path) -> Result<fs::File, AuditError> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|source| AuditError::Io {
            path: path.to_path_buf(),
            source,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn should_append_query_and_verify_hash_chain_when_recording_events() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();

        log.record(NewAuditEvent {
            session_id: "local".into(),
            caller: "cli".into(),
            pid: Some(1234),
            secret_id: Some("OPENAI_API_KEY".into()),
            action: "http".into(),
            target_host: Some("api.openai.com".into()),
            method: Some("GET".into()),
            path: Some("/v1/models".into()),
            decision: AuditDecision::Allow,
            reason: "host allowed".into(),
            status_code: Some(200),
            scrubbed_count: 0,
            latency_ms: 42,
        })
        .unwrap();

        log.record(NewAuditEvent {
            session_id: "local".into(),
            caller: "cli".into(),
            pid: Some(1234),
            secret_id: Some("OPENAI_API_KEY".into()),
            action: "http".into(),
            target_host: Some("evil.example".into()),
            method: Some("POST".into()),
            path: Some("/steal".into()),
            decision: AuditDecision::Deny,
            reason: "host not in allowlist".into(),
            status_code: None,
            scrubbed_count: 0,
            latency_ms: 1,
        })
        .unwrap();

        let check = log.verify_chain().unwrap();
        assert!(check.valid);
        assert_eq!(check.entries_checked, 2);

        let denied = log
            .query(&AuditFilter {
                denied_only: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].target_host.as_deref(), Some("evil.example"));
    }

    #[test]
    fn should_detect_tampering_when_audit_line_is_modified() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path).unwrap();
        log.record(NewAuditEvent {
            session_id: "s1".into(),
            caller: "agent".into(),
            pid: None,
            secret_id: Some("KEY".into()),
            action: "http".into(),
            target_host: Some("api.example.com".into()),
            method: Some("GET".into()),
            path: Some("/".into()),
            decision: AuditDecision::Allow,
            reason: "ok".into(),
            status_code: Some(200),
            scrubbed_count: 0,
            latency_ms: 5,
        })
        .unwrap();

        let tampered = fs::read_to_string(&path)
            .unwrap()
            .replace("api.example.com", "evil.example.com");
        fs::write(&path, tampered).unwrap();

        let check = log.verify_chain().unwrap();
        assert!(!check.valid);
        assert_eq!(check.first_invalid_seq, Some(1));
    }
}
