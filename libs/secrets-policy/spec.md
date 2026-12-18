# `secrets-policy` Spec

## Purpose
Pure Policy Decision Point (PDP) implementing IETF CB4A separation: evaluates whether an agent request may apply a secret based strictly on non-secret metadata (`secrets-registry`), lease scope, and daemon panic lock state.

## Compile-Time Security Invariant
- `secrets-policy` has **zero dependency** on `secrets-store` and never touches raw secret values.

## Public API
- `PolicyDecision`: `{ allowed: bool, reason: String, warning: Option<String> }`.
- `evaluate_http(meta, lease, panic_locked, host, method, path) -> PolicyDecision`
- `evaluate_exec(meta, lease, panic_locked, mode, command_bin) -> PolicyDecision`
- `evaluate_sign(meta, lease, panic_locked) -> PolicyDecision`
- `evaluate_render(meta, lease, panic_locked) -> PolicyDecision`
- `evaluate_check(meta, lease, panic_locked) -> PolicyDecision`
- `host_matches_allowlist(host, allowlist) -> bool` (exact match or `*.domain.tld` wildcard, case-insensitive, strips port).
