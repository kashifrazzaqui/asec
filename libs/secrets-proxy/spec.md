# `secrets-proxy` Spec

## Purpose
Implements the Credential Delivery Point (CDP) engines that discreetly apply secrets from `secrets-store` after `secrets-policy` authorizes the operation:
1. **Direct HTTP Broker** (`broker.rs`): 7+ injection styles (`bearer`, `header`, `basic`, `basic_secret`, `query`, `json_body`, `form_body`, `hmac_sig`), cross-host redirect protection, HTTP/2 + HTTP/1.1 upstream transport, and multi-variant response scrubbing.
2. **Local Reverse Proxy** (`reverse.rs`): `/v1/proxy/{id}/{path...}` drop-in `base_url` proxy with streaming SSE support and scrubbed responses.
3. **Selective CONNECT MITM Proxy** (`mitm.rs`): persistent local CA + combined public/local `ca-bundle.pem`, dynamic cached leaf certificates (`h2` + `http/1.1` ALPN), selective TLS interception ONLY for allowlisted hosts (raw TCP passthrough for all other domains), and session-bound opaque placeholder (`as_ph_...`) swapping.
4. **Blind Signer** (`sign.rs`): HMAC-SHA256, HMAC-SHA512, and HS256 JWT signing without exposing signing keys.
5. **Scoped Exec Runner** (`exec.rs`): proxy-mode placeholder default + low-friction `env`/`file`/`fd` modes with concurrent stdout/stderr scrubbing.
6. **Ephemeral Template Renderer** (`render.rs`): `{{secret:KEY}}` rendering into auto-unlinked `0600` temp files.

## Security Invariants
- Never leaks credentials across cross-host HTTP redirects.
- Never swaps an opaque placeholder on a host outside its bound `allowed_hosts`.
- Always scrubs response/subprocess outputs and returns scrubbed counts for audit logging.
