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
        patterns.sort_by_key(|a| std::cmp::Reverse(a.needle.len()));
        Self { patterns }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Maximum byte length of any tracked secret variant (raw, base64, hex, URL, JSON).
    pub fn max_needle_len(&self) -> usize {
        self.patterns.first().map(|p| p.needle.len()).unwrap_or(0)
    }

    /// Creates a stateful rolling-window scrubber for chunked / SSE byte streams.
    pub fn stream(&self) -> StreamScrubber {
        StreamScrubber::new(self.clone())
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

/// Stateful streaming scrubber for chunked / SSE responses.
/// Holds back only the minimal tail bytes that match a proper prefix of a tracked secret
/// variant (or an incomplete trailing UTF-8 code point), so normal non-matching SSE tokens
/// flush immediately while secrets split across chunk boundaries are still caught.
#[derive(Debug, Clone)]
pub struct StreamScrubber {
    scrubber: Scrubber,
    pending: Vec<u8>,
}

impl StreamScrubber {
    pub fn new(scrubber: Scrubber) -> Self {
        Self {
            scrubber,
            pending: Vec::new(),
        }
    }

    pub fn scrubber(&self) -> &Scrubber {
        &self.scrubber
    }

    /// Feeds the next stream chunk and returns `(safe_scrubbed_bytes, scrubbed_hit_count)`.
    pub fn push(&mut self, chunk: &[u8]) -> (Vec<u8>, usize) {
        if self.scrubber.patterns.is_empty() {
            return (chunk.to_vec(), 0);
        }
        if chunk.is_empty() {
            return (Vec::new(), 0);
        }

        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(chunk);

        let mut earliest_hold = buf.len();
        let mut total_hits = 0usize;

        let patterns = &self.scrubber.patterns;
        let mut group_start = 0usize;
        while group_start < patterns.len() {
            let group_len = patterns[group_start].needle.len();
            let mut group_end = group_start + 1;
            while group_end < patterns.len() && patterns[group_end].needle.len() == group_len {
                group_end += 1;
            }

            // 1. Replace complete matches ending at or before `earliest_hold`.
            for pat in &patterns[group_start..group_end] {
                if earliest_hold < group_len {
                    continue;
                }
                let needle = pat.needle.as_bytes();
                let replacement = format!("[REDACTED:{}]", pat.secret_id);
                let (mut scrubbed_prefix, hits) =
                    replace_bytes(&buf[..earliest_hold], needle, replacement.as_bytes());
                if hits > 0 {
                    total_hits += hits;
                    let new_earliest = scrubbed_prefix.len();
                    scrubbed_prefix.extend_from_slice(&buf[earliest_hold..]);
                    buf = scrubbed_prefix;
                    earliest_hold = new_earliest;
                }
            }

            // 2. Pull `earliest_hold` back if any match in this length group straddles
            //    `earliest_hold` (preventing partial emission of a deferred match) or if
            //    the tail of `buf` is a proper prefix of any pattern in this group.
            for pat in &patterns[group_start..group_end] {
                let needle = pat.needle.as_bytes();
                if earliest_hold < buf.len() && buf.len() >= group_len {
                    let scan_start = earliest_hold.saturating_sub(group_len - 1);
                    let scan_end = earliest_hold.min(buf.len() - group_len + 1);
                    for pos in scan_start..scan_end {
                        if pos + group_len > earliest_hold && &buf[pos..pos + group_len] == needle {
                            earliest_hold = earliest_hold.min(pos);
                            break;
                        }
                    }
                }

                let max_k = buf.len().min(needle.len().saturating_sub(1));
                for k in (1..=max_k).rev() {
                    let start = buf.len() - k;
                    if buf[start] == needle[0] && &buf[start..] == &needle[..k] {
                        earliest_hold = earliest_hold.min(start);
                        break;
                    }
                }
            }

            group_start = group_end;
        }

        let emit_end = adjust_utf8_boundary(&buf, earliest_hold);
        self.pending = buf.split_off(emit_end);
        (buf, total_hits)
    }

    /// Flushes and scrubs any remaining buffered tail bytes at end-of-stream.
    pub fn finish(mut self) -> (Vec<u8>, usize) {
        if self.pending.is_empty() {
            return (Vec::new(), 0);
        }
        let tail = std::mem::take(&mut self.pending);
        self.scrubber.scrub_bytes(&tail)
    }
}

/// If `buf[..end]` ends with an incomplete valid UTF-8 code point (1-3 trailing bytes),
/// backs up to the start of that code point so emitted chunks never split valid UTF-8.
fn adjust_utf8_boundary(buf: &[u8], end: usize) -> usize {
    if end == 0 {
        return 0;
    }
    let max_back = end.min(3);
    for back in 1..=max_back {
        let b = buf[end - back];
        if (b & 0xC0) == 0x80 {
            // UTF-8 continuation byte; keep scanning backwards for lead byte.
            continue;
        }
        let expected_len = if b < 0x80 {
            1
        } else if (0xC2..=0xDF).contains(&b) {
            2
        } else if (0xE0..=0xEF).contains(&b) {
            3
        } else if (0xF0..=0xF4).contains(&b) {
            4
        } else {
            // Invalid UTF-8 byte (binary stream): do not hold back.
            return end;
        };
        if back < expected_len {
            return end - back;
        }
        return end;
    }
    end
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

    #[test]
    fn should_scrub_secret_split_at_every_byte_offset_in_stream() {
        let secret = "sk-stream-secret-987654321";
        let scrubber = Scrubber::from_secrets(&[("API_KEY".into(), SecretString::from(secret))]);
        assert!(scrubber.max_needle_len() >= secret.len());

        let payload = format!("data: {{\"echo\":\"{secret}\"}}\n\n");
        let bytes = payload.as_bytes();

        // Exhaustively test every 2-chunk split position across the payload.
        for split in 1..bytes.len() {
            let mut ss = scrubber.stream();
            let (mut out, mut hits) = ss.push(&bytes[..split]);
            let (p2, h2) = ss.push(&bytes[split..]);
            out.extend_from_slice(&p2);
            hits += h2;
            let (tail, h3) = ss.finish();
            out.extend_from_slice(&tail);
            hits += h3;

            let text = String::from_utf8(out).unwrap();
            assert_eq!(
                text, "data: {\"echo\":\"[REDACTED:API_KEY]\"}\n\n",
                "split at {split} failed"
            );
            assert_eq!(hits, 1, "split at {split} hit count");
        }

        // Test 3-chunk split across a base64-encoded variant.
        let b64 = STANDARD.encode(secret.as_bytes());
        let mut ss = scrubber.stream();
        let mut combined = Vec::new();
        let (a, h1) = ss.push(format!("prefix {}", &b64[..6]).as_bytes());
        let (b, h2) = ss.push(b64[6..15].as_bytes());
        let (c, h3) = ss.push(format!("{} suffix", &b64[15..]).as_bytes());
        let (d, h4) = ss.finish();
        combined.extend_from_slice(&a);
        combined.extend_from_slice(&b);
        combined.extend_from_slice(&c);
        combined.extend_from_slice(&d);
        let text = String::from_utf8(combined).unwrap();
        assert_eq!(text, "prefix [REDACTED:API_KEY] suffix");
        assert_eq!(h1 + h2 + h3 + h4, 1);
    }

    #[test]
    fn should_flush_normal_sse_tokens_immediately_and_preserve_split_utf8() {
        let secret = "sk-live-secret-abcdef123456";
        let scrubber = Scrubber::from_secrets(&[("OPENAI_KEY".into(), SecretString::from(secret))]);
        let mut ss = scrubber.stream();

        // Normal SSE chunk with no matching prefix flushes immediately (zero latency).
        let normal = b"data: {\"delta\":\"hello\"}\n\n";
        let (out, hits) = ss.push(normal);
        assert_eq!(out, normal);
        assert_eq!(hits, 0);

        // 4-byte UTF-8 emoji 🚀 (F0 9F 9A 80) + 3-byte CJK 你 (E4 BD A0) split across chunks.
        let utf8_msg = "ok 🚀 你好!";
        let raw = utf8_msg.as_bytes();
        let split = 5; // lands mid-emoji after F0 9F
        let (c1, _) = ss.push(&raw[..split]);
        assert!(
            std::str::from_utf8(&c1).is_ok(),
            "emitted chunk must stay valid UTF-8"
        );
        let (c2, _) = ss.push(&raw[split..]);
        assert!(
            std::str::from_utf8(&c2).is_ok(),
            "emitted chunk must stay valid UTF-8"
        );
        let (tail, _) = ss.finish();

        let mut all = Vec::new();
        all.extend_from_slice(&c1);
        all.extend_from_slice(&c2);
        all.extend_from_slice(&tail);
        assert_eq!(String::from_utf8(all).unwrap(), utf8_msg);
    }

    #[test]
    fn should_handle_prefix_shadowed_and_overlapping_secrets_in_stream() {
        let scrubber = Scrubber::from_secrets(&[
            ("SHORT_KEY".into(), SecretString::from("sk-123456")),
            ("LONG_KEY".into(), SecretString::from("sk-1234567890")),
            ("OVERLAP_KEY".into(), SecretString::from("1234567890abc")),
        ]);

        // Case 1: longer secret arrives across boundary — must NOT prematurely emit trailing digits.
        let mut ss = scrubber.stream();
        let (c1, _) = ss.push(b"tok=sk-123456");
        assert_eq!(String::from_utf8(c1).unwrap(), "tok=");
        let (c2, _) = ss.push(b"7890 done");
        let (tail, _) = ss.finish();
        let rest = format!(
            "{}{}",
            String::from_utf8(c2).unwrap(),
            String::from_utf8(tail).unwrap()
        );
        assert_eq!(rest, "[REDACTED:LONG_KEY] done");

        // Case 2: shorter secret followed by non-matching bytes still scrubs cleanly.
        let mut ss2 = scrubber.stream();
        let (c1, _) = ss2.push(b"tok=sk-123456");
        let (c2, _) = ss2.push(b" done");
        let (tail, _) = ss2.finish();
        let all = format!(
            "{}{}{}",
            String::from_utf8(c1).unwrap(),
            String::from_utf8(c2).unwrap(),
            String::from_utf8(tail).unwrap()
        );
        assert_eq!(all, "tok=[REDACTED:SHORT_KEY] done");

        // Case 3: straddling match (SHORT_KEY vs OVERLAP_KEY) when stream ends cleanly.
        let mut ss3 = scrubber.stream();
        let (c1, _) = ss3.push(b"sk-123456");
        let (tail, _) = ss3.finish();
        let all = format!(
            "{}{}",
            String::from_utf8(c1).unwrap(),
            String::from_utf8(tail).unwrap()
        );
        assert_eq!(all, "[REDACTED:SHORT_KEY]");
    }
}
