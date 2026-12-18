# `secrets-audit` Spec

## Purpose
Maintains an append-only, SHA-256 hash-chained JSONL audit log (`~/.agent-secrets/audit.jsonl`, `0600`) recording every secret access, policy decision, and admin mutation without ever logging raw secret values or request/response bodies.

## Public API
- `AuditLog::open(path)` — loads tip hash/sequence if existing file is present.
- `record(event: NewAuditEvent) -> Result<AuditEntry>` — computes `entry_hash = SHA-256(prev_hash || canonical_json)` and appends line atomically under lock.
- `query(filter: AuditFilter) -> Result<Vec<AuditEntry>>` — tail, filter by `secret_id`, `session_id`, or `denied_only`.
- `verify_chain() -> Result<ChainVerification>` — verifies unbroken SHA-256 hash chain from genesis (`"0".repeat(64)`).
