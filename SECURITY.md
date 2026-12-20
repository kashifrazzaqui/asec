# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `agent-secrets` (`asec`), please report it privately rather than opening a public GitHub issue:

- Use **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability`) on https://github.com/kashifrazzaqui/agent-secrets.

Please include:
- A clear description of the issue and impact.
- Exact reproduction steps or a minimal proof of concept.
- Affected OS, Rust version, and `asec --version` output.

## Threat Model & Security Boundaries

`agent-secrets` is designed for **safe local credential hygiene with AI coding agents and developer tools**: keeping raw API keys out of LLM prompts, conversation transcripts, MCP configs, git repositories, and logs.

### Enforced Guarantees

- **Zero raw-secret exposure on agent/MCP surfaces:** `secrets-policy` and `secrets-mcp` have zero compile-time dependency on `secrets-store`. No agent HTTP endpoint or MCP tool returns raw secret values.
- **Admin vs. Agent plane split:** Secret mutations, policy changes, lease management, panic lock, `git-credential`, and human break-glass `reveal` are served strictly on the `0600` local Admin Unix domain socket (`~/.agent-secrets/run/admin.sock`), never bound to TCP.
- **Fail-closed host policies & redirect protection:** Outbound HTTP requests only inject secrets when the destination host matches `allowed_hosts`. Cross-host redirects are blocked so credentials cannot leak via open redirects.
- **Exact placeholder-to-secret binding:** Session placeholders (`as_ph_...`) issued for reverse-proxy or MITM-proxy use are bound to a single `secret_id`, its `allowed_hosts`, and its originating lease/session.
- **Loopback CSRF & DNS-rebinding defenses:** Loopback TCP listeners reject any request carrying a browser `Origin` header (`403`), reject non-loopback `Host` headers (`403`), and require a valid Bearer token (local agent token, scoped lease, or target-bound reverse-proxy placeholder).
- **Scoped leases & panic killswitch:** Scoped leases restrict secret visibility, access modes, and MCP tool/resource access. `asec panic` immediately locks the daemon and revokes all active leases and placeholders.
- **Multi-variant response & output scrubbing:** HTTP responses and subprocess stdout/stderr are scrubbed across raw, Base64, hex, URL-encoded, and JSON-escaped variants, and every access decision is recorded in a SHA-256 hash-chained audit log.

### Non-Goals / Out of Scope

- **Active same-UID local attackers:** Because raw values remain in `~/.secrets` (`0600`) for shell compatibility, any unsandboxed process running under your own Unix UID can read `~/.secrets` directly unless restricted by OS sandboxing (such as `asec sandbox` on macOS, containers, or dedicated users) or harness deny rules (`asec doctor --harden-harnesses`).
- **Adversarial exfiltration in raw `exec --mode env|file|fd`:** Subprocesses explicitly granted raw secret values can intentionally transform or exfiltrate those values outside standard encodings. Prefer `asec http`, local reverse proxy, or default `--mode auto` (proxy placeholder mode) whenever a secret is HTTP-bound, and lock down sensitive secrets with `allow_raw_exec = false` or `allowed_commands`.
- **Streaming cross-chunk scrubbing edge cases:** Streaming reverse-proxy responses (`SSE` / chunked) scrub each chunk independently for low latency; an echoed secret split across a chunk boundary may not match a single chunk buffer.
