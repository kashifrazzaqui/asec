# `secrets-registry` Spec

## Purpose
Stores non-secret metadata, host/method/path/exec binding policies, lifecycle status, reusable `exec` profiles, and scoped agent leases in `~/.agent-secrets/registry.toml` (strictly separated from raw secret values in `~/.secrets`).

## Public API
- `Registry`: TOML-backed persistent metadata store (`load`, `save` atomic `0600`, `get_secret`, `upsert_secret`, `remove_secret`, `list_secrets`, `infer_and_import_keys`).
- `SecretMeta`, `SecretBinding`, `InjectionSpec` (7 styles: `Bearer`, `Header`, `Basic`, `BasicSecret`, `Query`, `JsonBody`, `FormBody`, `HmacSig`), `SecretLifecycle`, `SecretStatus`, `Sensitivity`, `ExecMode`, `HealthcheckConfig`.
- `ExecProfile`: named bundle of secrets + exec mode + optional env mapping + optional command allowlist.
- `LeaseRecord` & `LeaseStore`: SHA-256 hashed bearer tokens with TTL, caller/project metadata, scoped secret list, and revocation.
- `infer_secret_meta(key: &str) -> SecretMeta`: built-in provider catalog auto-inferring provider, base URL, allowed hosts, injection style, and healthcheck URL for 25+ common API key patterns.

## Invariants
- Never stores raw secret values or raw lease tokens on disk (leases store `SHA-256(token)`).
- Writes atomically via temp file + `rename`.
