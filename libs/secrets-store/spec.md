# `secrets-store` Spec

## Purpose
Manages reading, live-watching, and atomically updating POSIX `~/.secrets` (`export KEY=VALUE`) files while keeping raw secret values wrapped in zeroized `secrecy::SecretString` memory.

## Public API
- `SecretStore`: thread-safe store backed by a single POSIX file (`0600`).
  - `load(path)` — parse file (or initialize empty in-memory map if missing).
  - `reload()` — re-read file from disk atomically into memory.
  - `keys()` -> `Vec<String>` (sorted, values never exposed).
  - `contains(key)` -> `bool`.
  - `get(key)` -> `Option<SecretString>` (cloned zeroizing wrapper).
  - `fingerprint(key)` -> `Option<String>` (first 8 hex chars of `SHA-256(key:value)`).
  - `all_values_for_scrubbing()` -> `Vec<(String, SecretString)>`.
  - `set(key, value)` — validates key identifier (`[A-Za-z_][A-Za-z0-9_]*`), preserves comments and line order, writes atomically via temp file + `0600` + `sync_all` + `rename`.
  - `remove(key)` -> `bool` — removes line atomically while preserving remaining lines.
  - `file_permissions_ok()` -> `Result<bool>` — verifies `0600` mode on Unix.
  - `watch(on_change)` -> `WatcherHandle` — watches parent directory via `notify` to catch atomic renames.
- `validate_key_name(key: &str) -> Result<(), StoreError>`.

## Security Invariants
- Secret values are never printed in `Debug` or `Display` output.
- Writes always use a `0600` sibling temp file + atomic `rename`, never in-place truncation.
