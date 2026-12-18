use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use schemars::JsonSchema;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

const MIN_SECRET_LEN: usize = 6;

#[derive(Debug, Clone)]
struct Pattern {
    secret_id: String,
    variant: &'static str,
    needle: String,
}

#[derive(Debug, Clone, Default)]
pub struct Scrubber {
    patterns: Vec<Pattern>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubOutcome {
    pub text: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LeakFinding {
    pub path: String,
    pub line: usize,
    pub secret_id: String,
    pub variant: String,
}

impl Scrubber {
    pub fn from_secrets(pairs: &[(String, SecretString)]) -> Self {
        let mut patterns = Vec::new();
        for (id, secret) in pairs {
            let raw = secret.expose_secret();
            if raw.len() < MIN_SECRET_LEN {
                continue;
            }
            push_unique(&mut patterns, id, "raw", raw.to_string());

            let bytes = raw.as_bytes();
            push_unique(&mut patterns, id, "base64", STANDARD.encode(bytes));
            push_unique(
                &mut patterns,
                id,
                "base64_no_pad",
                STANDARD_NO_PAD.encode(bytes),
            );
            push_unique(&mut patterns, id, "base64_url", URL_SAFE.encode(bytes));
            push_unique(
                &mut patterns,
                id,
                "base64_url_no_pad",
                URL_SAFE_NO_PAD.encode(bytes),
            );

            let hex_lower = hex::encode(bytes);
            let hex_upper = hex_lower.to_ascii_uppercase();
            push_unique(&mut patterns, id, "hex", hex_lower);
            push_unique(&mut patterns, id, "hex_upper", hex_upper);

            let url_enc = urlencoding::encode(raw).into_owned();
            if url_enc != raw {
                push_unique(&mut patterns, id, "url_encoded", url_enc);
            }

            if let Ok(json_str) = serde_json::to_string(raw) {
                let inner = json_str.trim_matches('"').to_string();
                if inner != raw {
                    push_unique(&mut patterns, id, "json_escaped", inner);
                }
            }
        }

        // Longest needle first avoids partial replacements when one secret is a substring of another.
        patterns.sort_by(|a, b| b.needle.len().cmp(&a.needle.len()));
        Self { patterns }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn scrub_text(&self, input: &str) -> ScrubOutcome {
        if self.patterns.is_empty() || input.is_empty() {
            return ScrubOutcome {
                text: input.to_string(),
                count: 0,
            };
        }
        let mut out = input.to_string();
        let mut count = 0usize;
        for pat in &self.patterns {
            if out.contains(&pat.needle) {
                let hits = out.matches(&pat.needle).count();
                count += hits;
                let marker = format!("[REDACTED:{}]", pat.secret_id);
                out = out.replace(&pat.needle, &marker);
            }
        }
        ScrubOutcome { text: out, count }
    }

    pub fn scrub_bytes(&self, input: &[u8]) -> (Vec<u8>, usize) {
        if self.patterns.is_empty() || input.is_empty() {
            return (input.to_vec(), 0);
        }
        match std::str::from_utf8(input) {
            Ok(text) => {
                let res = self.scrub_text(text);
                (res.text.into_bytes(), res.count)
            }
            Err(_) => {
                // Binary payload: scan exact raw byte sequences without corrupting non-UTF8 data.
                let mut buf = input.to_vec();
                let mut count = 0usize;
                for pat in &self.patterns {
                    let needle = pat.needle.as_bytes();
                    let replacement = format!("[REDACTED:{}]", pat.secret_id);
                    let rep_bytes = replacement.as_bytes();
                    let (next, hits) = replace_bytes(&buf, needle, rep_bytes);
                    if hits > 0 {
                        count += hits;
                        buf = next;
                    }
                }
                (buf, count)
            }
        }
    }

    /// Recursively scans text files under `root` for accidental leaks of registered secrets.
    pub fn scan_directory(&self, root: &Path) -> io::Result<Vec<LeakFinding>> {
        let mut findings = Vec::new();
        if self.patterns.is_empty() {
            return Ok(findings);
        }
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if path.is_dir() {
                    if matches!(
                        name_str.as_ref(),
                        ".git" | "target" | "node_modules" | ".venv" | "dist" | "build"
                    ) {
                        continue;
                    }
                    stack.push(path);
                } else if path.is_file() {
                    self.scan_file(&path, &mut findings);
                }
            }
        }
        findings.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
        Ok(findings)
    }

    fn scan_file(&self, path: &Path, findings: &mut Vec<LeakFinding>) {
        let Ok(meta) = fs::metadata(path) else {
            return;
        };
        // Skip very large files (> 5 MiB) to keep scanning fast.
        if meta.len() > 5 * 1024 * 1024 {
            return;
        }
        let Ok(content) = fs::read_to_string(path) else {
            return;
        };
        let display = path_display(path);
        for (idx, line) in content.lines().enumerate() {
            for pat in &self.patterns {
                if line.contains(&pat.needle) {
                    findings.push(LeakFinding {
                        path: display.clone(),
                        line: idx + 1,
                        secret_id: pat.secret_id.clone(),
                        variant: pat.variant.to_string(),
                    });
                    break;
                }
            }
        }
    }
}

fn path_display(path: &Path) -> String {
    let pb: PathBuf = path.to_path_buf();
    pb.to_string_lossy().into_owned()
}

fn push_unique(patterns: &mut Vec<Pattern>, id: &str, variant: &'static str, needle: String) {
    if needle.len() < MIN_SECRET_LEN {
        return;
    }
    if !patterns
        .iter()
        .any(|p| p.secret_id == id && p.needle == needle)
    {
        patterns.push(Pattern {
            secret_id: id.to_string(),
            variant,
            needle,
        });
    }
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> (Vec<u8>, usize) {
    if needle.is_empty() || haystack.len() < needle.len() {
        return (haystack.to_vec(), 0);
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    let mut count = 0;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
            count += 1;
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn should_scrub_raw_base64_hex_and_url_encoded_variants_when_present() {
        let raw = "sk-live-abc/123+xyz";
        let scrubber = Scrubber::from_secrets(&[("MY_KEY".into(), SecretString::from(raw))]);

        let b64 = STANDARD.encode(raw.as_bytes());
        let hexed = hex::encode(raw.as_bytes());
        let urled = urlencoding::encode(raw);

        let payload = format!("raw={raw} b64={b64} hex={hexed} url={urled}");
        let res = scrubber.scrub_text(&payload);
        assert_eq!(res.count, 4);
        assert!(!res.text.contains(raw));
        assert!(!res.text.contains(&b64));
        assert!(!res.text.contains(&hexed));
        assert!(!res.text.contains(urled.as_ref()));
        assert!(res.text.contains("[REDACTED:MY_KEY]"));
    }

    #[test]
    fn should_detect_leaked_secrets_when_scanning_directory() {
        let dir = TempDir::new().unwrap();
        let leaked = "ghp_super_secret_token_987654";
        fs::write(
            dir.path().join("mcp.json"),
            format!("{{\"token\": \"{leaked}\"}}"),
        )
        .unwrap();
        fs::write(dir.path().join("clean.txt"), "nothing sensitive here").unwrap();

        let scrubber =
            Scrubber::from_secrets(&[("GITHUB_TOKEN".into(), SecretString::from(leaked))]);
        let findings = scrubber.scan_directory(dir.path()).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].secret_id, "GITHUB_TOKEN");
        assert_eq!(findings[0].line, 1);
        assert_eq!(findings[0].variant, "raw");
    }
}
