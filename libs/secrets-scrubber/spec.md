# `secrets-scrubber` Spec

## Purpose
Redacts accidental secret leakage from HTTP responses, subprocess stdout/stderr, and error messages across raw and common encoded transforms, and scans directories/configs for leaked registered secrets.

## Public API
- `Scrubber::from_secrets(pairs: &[(String, SecretString)]) -> Scrubber`: builds multi-variant pattern set (raw, Base64 std/no-pad/url-safe, lower/upper hex, URL-encoded, JSON-escaped) sorted longest-first for secrets >= 6 bytes.
- `scrub_text(&self, input: &str) -> ScrubOutcome { text, count }`.
- `scrub_bytes(&self, input: &[u8]) -> (Vec<u8>, usize)`.
- `scan_directory(&self, root: &Path) -> Result<Vec<LeakFinding>, io::Error>`: recursively scans files (skipping `.git`, `target`, `node_modules`) and returns `{path, line, secret_id, variant}` without printing secret values.
