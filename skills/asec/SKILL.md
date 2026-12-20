---
name: asec
description: Use the local asec (agent-secrets) credential broker via MCP, CLI, or HTTP/MITM proxies to discover and apply API keys without ever reading raw secret values. Use whenever calling third-party APIs, running scripts/CLIs/MCPs that need credentials, signing HMAC/JWT payloads, rendering secret config templates, auditing secret usage, or scanning for leaks.
---

# `asec` (`agent-secrets`)

Local Rust credential broker (binaries `asec` and `agent-secrets`) that keeps raw keys in your configured secrets file (`~/.secrets` by default, configurable via `asec config set --secrets-file <PATH>`, `--secrets-file`, or `AGENT_SECRETS_FILE`) and stores non-secret metadata/policies separately in `~/.agent-secrets/registry.toml`.

## Hard Safety Rules

- **NEVER** read, `cat`, `grep`, `source`, or print the raw secrets file (`~/.secrets` or any configured `AGENT_SECRETS_FILE`).
- **NEVER** call `asec reveal` (human break-glass only) or write raw API keys into prompts, logs, `.env` files, or `mcp.json`.
- Always reference secrets strictly by key ID (e.g. `OPENAI_API_KEY`, `DATABASE_URL`).
- If a key is missing or blocked by policy, report the gap and ask the user to run `asec import` or `asec policy` — never bypass the broker.

## First-Time Setup (Human / Admin)

If `secrets_list` or `asec list` returns no keys yet, guide the user through initialization:

```bash
# Optional: point asec at a file other than ~/.secrets
asec config set --secrets-file ~/.env

asec import --dry-run       # preview inferred providers, allowed_hosts, and auth styles
asec import                 # populate ~/.agent-secrets/registry.toml (auto-starts daemon)
asec daemon install         # optional: macOS launchd / Linux systemd --user login service
asec doctor --harden-harnesses
```

## MCP Server (`agent-secrets`)

- **Stdio (default, auto-starts daemon):** `asec mcp serve`
- **Embedded Streamable HTTP (inside daemon):** `http://127.0.0.1:8765/mcp` with header `Authorization: Bearer <token from ~/.agent-secrets/agent.token or asec lease create>`
- **Standalone HTTP (same auth + CSRF/Host hardening):** `asec mcp serve --transport http --port 8767`

### MCP Tools

| Tool | Purpose | Key Arguments |
|---|---|---|
| `secrets_list` | List secret IDs and safe metadata (`provider`, `allowed_hosts`, injection style, lifecycle status) | `tag?`, `project?`, `query?` |
| `secrets_describe` | Inspect one secret's metadata, `allowed_hosts`, injection spec, and healthcheck | `secret_id` |
| `secrets_http_request` | Send one blind authenticated HTTP/2 request with host enforcement, cross-host redirect blocking, and response scrubbing | `secret_id`, `method`, `url`, `headers?`, `query?`, `body?`, `inject?`, `timeout_secs?` |
| `secrets_check` | Run configured healthcheck probe(s) blindly | `secret_id?` |
| `secrets_sign` | Compute blind `hmac-sha256`, `hmac-sha512`, or `jwt-hs256` signature | `secret_id`, `algorithm`, `encoding?`, `payload` |
| `secrets_exec` | Run a command using a named profile in `registry.toml` (enforcing `allowed_commands`) with redacted stdout/stderr | `profile`, `command` (array), `stdin?` |
| `secrets_audit_recent` | Inspect recent sanitized audit log entries (allows and denials) | `limit?`, `secret_id?`, `denied_only?` |

### MCP Resources

- `secrets://catalog` — JSON catalog of non-secret metadata for registered keys (filtered by lease scope if using a scoped lease).
- `secrets://profiles` — JSON catalog of named `exec` profiles usable by `secrets_exec`.

> **Multi-key HTTP requests:** `secrets_http_request` binds one `secret_id`. When an API needs two credentials in the same request, use `asec http <KEY1> <METHOD> <URL> --extra <KEY2[=INJECT_SPEC]>`.

## Choosing the Right Injection Mode

| Need | Preferred Interface | Example |
|---|---|---|
| Single authenticated HTTP API call | MCP `secrets_http_request` or `asec http` | `asec http OPENAI_API_KEY GET https://api.openai.com/v1/models` |
| Multi-key HTTP API call | `asec http ... --extra` | `asec http API_KEY POST https://api.example.com/v1/ping --extra API_SECRET=header:X-API-Secret` |
| SDK with custom `base_url` / streaming SSE | Local Reverse Proxy (`127.0.0.1:8765`, zero CA setup) | Point `base_url` at `http://127.0.0.1:8765/v1/proxy/{KEY}/...` using a placeholder (`as_ph_...`) or `Authorization: Bearer $AGENT_SECRETS_TOKEN` |
| Run a script/SDK against HTTP APIs | `asec exec` (`--mode auto` uses Selective CONNECT MITM `127.0.0.1:8766` + `as_ph_...` placeholders — raw key never enters child RAM) | `asec exec -s OPENAI_API_KEY -- python3 run_eval.py` |
| Non-HTTP CLI, DB client, or third-party MCP | `asec exec --mode env` or `--mode fd` (in-memory Unix pipe at `/dev/fd/N`, zero disk writes) | `asec exec -s DATABASE_URL --mode env -- psql -c "SELECT 1;"` |
| Reusable command/MCP profile | `asec profile add` + `asec exec --profile` (or MCP `secrets_exec`) | `asec profile add github-mcp -s GITHUB_TOKEN --mode env --allowed-commands npx` |
| Config file containing secrets | `asec render` (`{{secret:KEY}}` -> ephemeral `0600` file via daemon, deleted on exit) | `asec render --in config.tpl.json --as-env APP_CONFIG -- ./app` |
| HMAC / HS256 JWT signing | MCP `secrets_sign` or `asec sign` | `asec sign WEBHOOK_SECRET --alg hmac-sha256 --enc hex -d "$payload"` |
| Interactive shell placeholders | `asec env` | `eval "$(asec env -s OPENAI_API_KEY)"` |
| Git HTTPS credentials (GitHub, GitLab, Bitbucket, custom) | `asec git-credential` | `git config credential.helper 'asec git-credential'` |

### `asec http` Injection Overrides (`--inject`)

When a key's default injection spec in `registry.toml` needs an override on a single request:
`bearer` | `header:NAME[:PREFIX]` | `basic:USER` | `basic-secret:USER_KEY` | `query:PARAM` | `json:PATH` | `form:FIELD` | `hmac:HEADER[:sha256|sha512[:PREFIX]]`

Useful flags: `-H "Name: Value"`, `-q "k=v"`, `-d '{...}'` (`-d @file` or `-d -` for stdin), `--extra KEY[=INJECT_SPEC]`, `--timeout <SECS>`, `--json`.

### `asec exec` Modes (`--mode`)

- `auto` (default): placeholder proxy mode for HTTP-bound secrets; scrubbed `env` for non-HTTP secrets (e.g. `DATABASE_URL`).
- `proxy`: force placeholder proxy mode (reverse proxy via `*_BASE_URL` + selective CONNECT MITM on `127.0.0.1:8766`).
- `env`: inject real env var into child process while scrubbing stdout/stderr.
- `file`: write real value to an ephemeral `0600` temp file (`KEY` and `KEY_FILE` hold the path), deleted immediately on exit.
- `fd`: pass real value over an in-memory Unix pipe (`KEY=/dev/fd/<N>`, `KEY_FD=<N>`), zero bytes on disk.

## Policy, Leases, Config, Audit, and Hygiene

- **Inspect metadata:** `asec list`, `asec describe <KEY>`, `asec search <QUERY>`, `asec check [KEY]`
- **Configuration (CLI > env > `config.toml` > defaults):** `asec config show`, `asec config set --secrets-file <PATH>`, `asec config reset`; global flags `--secrets-file`, `--home`, `--http-port`, `--proxy-port`; env vars `AGENT_SECRETS_FILE`, `AGENT_SECRETS_HOME`, `AGENT_SECRETS_PORT`, `AGENT_SECRETS_PROXY_PORT`, `AGENT_SECRETS_TOKEN`, `AGENT_SECRETS_CALLER`
- **Policies & profiles (admin UDS):** `asec meta edit`, `asec policy allow-host <KEY> <HOST>`, `asec policy set`, `asec profile add|list|rm`
- **Key lifecycle (admin UDS, never on MCP/TCP):** `asec add`, `asec set`, `asec rotate`, `asec rollback`, `asec disable`, `asec enable`, `asec deprecate`, `asec revoke`, `asec rm`
- **Scoped TTL agent leases:** `asec lease create|list|revoke` (pass token via `AGENT_SECRETS_TOKEN` or `Authorization: Bearer ...`)
- **Audit & leak detection:** `asec audit --verify`, `asec scan .`, `asec doctor`, `asec sandbox -- <cmd>` (macOS Seatbelt)
- **Emergency killswitch:** `asec panic` (locks daemon and revokes all leases/placeholders) / `asec unpanic`

## Troubleshooting

| Symptom | Cause & Fix |
|---|---|
| `secrets_list` returns 0 keys | The registry is empty or pointing at the wrong secrets file. Check `asec config show`, then ask the user to run `asec import`. |
| `403` / policy denied on host, method, or command | Run `secrets_describe` and `secrets_audit_recent` (`denied_only: true`) to see the enforced rule; ask the user to update policy with `asec policy` or `asec profile` if legitimate. |
| Need two keys in one HTTP call | Use `asec http <KEY1> <METHOD> <URL> --extra <KEY2>` instead of `secrets_http_request`. |
| Daemon unreachable or locked | Check `asec doctor`; if locked after `asec panic`, the user must run `asec unpanic`. |
| Tempted to fall back to `cat` / `source` on the secrets file | Do not bypass `asec` — report the missing key or policy denial to the user instead. |
