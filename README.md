# `agent-secrets` (`asec`)

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

> **Let AI coding agents and scripts use your API keys without ever seeing the raw values — keeping secrets out of prompts, transcripts, and accidental git commits.** You keep your existing secrets file (`~/.secrets` by default, configurable via `AGENT_SECRETS_FILE`), while `asec` injects credentials on the wire, locks each key to its allowed domains, and scrubs accidental leaks from responses and terminal output automatically.

Local, single-binary Rust credential broker shipping a **CLI**, **HTTP/2 API + Reverse/MITM Proxy**, and **MCP `2026-07-28` server**.

## Key Capabilities

- **`~/.secrets` Native Custody:** Reads, live-watches, and atomically updates (`0600`) your existing `~/.secrets` (`export KEY=VALUE`) file — zero breakage to shell scripts or `.zshrc`.
- **Separated Non-Secret Metadata & Policy (`~/.agent-secrets/registry.toml`):** Stores descriptions, provider tags, fail-closed `allowed_hosts`, method/path rules, injection styles, healthchecks, and rotation metadata completely outside `~/.secrets`.
- **Three Blind HTTP Injection Modes (HTTP/2 + HTTP/1.1):**
  1. **Direct HTTP Broker** (`asec http` / `POST /v1/http` / MCP `secrets_http_request`) supporting 7+ injection styles (`bearer`, `header`, `basic`, `basic_secret`, `query`, `json_body`, `form_body`, `hmac_sig`), cross-host redirect protection, and multi-variant response scrubbing.
  2. **Local Reverse Proxy** (`http://127.0.0.1:8765/v1/proxy/{KEY}/...`) for drop-in SDK `base_url` usage with streaming SSE support and zero CA-cert setup.
  3. **Selective CONNECT MITM Proxy** (`http://127.0.0.1:8766`) that intercepts **only** allowlisted hosts (HTTP/2 + HTTP/1.1 ALPN), swaps session-bound placeholders (`as_ph_...`) on the wire, and passes all other HTTPS traffic through raw TCP untouched.
- **Discreet Non-HTTP & Developer Workflows:**
  - `asec exec` — placeholder proxy mode automatically for HTTP-bound secrets, smooth `--mode env|file|fd` (`fd` passes secrets over in-memory Unix pipes at `/dev/fd/N` with zero disk writes) with stdout/stderr scrubbing for databases, tests, and wrapping third-party MCP servers (`mcp.json`).
  - `asec render` — renders `{{secret:KEY}}` templates into ephemeral `0600` temp files inside the daemon (honoring leases, panic lock, and audit logging) deleted immediately on exit.
  - `asec sign` — blind HMAC-SHA256 / HMAC-SHA512 / HS256 JWT signing.
  - `asec git-credential` — host-scoped `git` credential helper for GitHub, GitLab, Bitbucket, and custom Git hosts (audited and panic-aware via the Admin Unix socket).
- **MCP `2026-07-28` Server (`rmcp` v3):** Both `stdio` (`asec mcp serve`) and always-on Streamable HTTP (`http://127.0.0.1:8765/mcp`) with `server/discover`, stateless `_meta`, `subscriptions/listen` live catalog updates, per-request scoped lease enforcement, JSON Schema 2020-12 `outputSchema`, `ToolAnnotations`, and backward compatibility for `2025-11-25`/`2025-06-18` clients.
- **Always-On + Auto-Starting Daemon:** Automatically starts in the background (race-free `flock`) the first time any command is run; run `asec daemon install` to install a macOS `launchd` LaunchAgent or Linux `systemd --user` service for persistent availability from login.
- **Lifecycle & Security Hygiene:** Auto-inferring `import`, `rotate` with pre-commit healthcheck + `rollback`, `disable`/`deprecate`/`revoke`, scoped TTL `lease` tokens, instant `panic` killswitch, SHA-256 hash-chained `audit` log, `scan` leak detector, `doctor`, and optional macOS Seatbelt `sandbox` wrapper.

## Platform Support

- **macOS & Linux:** Full support (`asec daemon install` configures `launchd` on macOS and `systemd --user` on Linux; `--clipboard` uses `pbcopy` on macOS and `wl-copy`/`xclip`/`xsel` on Linux; `asec sandbox` is macOS Seatbelt-only).
- **Windows:** Not currently supported (the daemon relies on Unix domain sockets, `flock`, and POSIX signals).

## Install

Requires **Rust 1.91+**.

```bash
# Install directly from GitHub
cargo install --git https://github.com/kashifrazzaqui/asec --locked asec

# Or from a local clone
cargo install --path apps/asec --locked
```

Installs both `asec` and `agent-secrets`.

## Set Up with Your Coding Agent

Don't want to wire everything up manually? Paste this prompt into your coding agent (Codex, Cursor, OpenCode, Antigravity, etc.):

```text
Install and configure `asec` (https://github.com/kashifrazzaqui/asec) as my local credential broker and MCP server.

Strict safety rule: NEVER read, `cat`, `grep`, `source`, or print the contents of my secrets file (`~/.secrets` or any `.env` file).

Steps:
1. Check that Rust 1.91+ is installed (`rustc --version`), then install `asec`:
   cargo install --git https://github.com/kashifrazzaqui/asec --locked asec
2. Ask me where my secrets file lives if it is not `~/.secrets`. If I use a different path, save it with:
   asec config set --secrets-file <PATH>
3. Run `asec import --dry-run` to preview inferred providers and allowed hosts, then run `asec import`.
4. Run `asec daemon install` so the background broker starts automatically on login, then verify with `asec list` and `asec doctor`.
5. Configure the `agent-secrets` MCP server in my current coding agent harness:
   - stdio command: `asec`, args: `["mcp", "serve"]`
   - or Streamable HTTP: `http://127.0.0.1:8765/mcp` (using Bearer token from `~/.agent-secrets/agent.token` or a scoped lease from `asec lease create`)
6. Run `asec doctor --harden-harnesses` and offer to apply the recommended deny rules so agents cannot read my raw secrets file directly.
```

### Ongoing Agent Rule (`AGENTS.md` / Cursor Rules)

Drop this short rule into your global or project agent instructions so your agent uses `asec` automatically:

```markdown
- Never read, `cat`, `grep`, `source`, or print `~/.secrets` (or any configured `AGENT_SECRETS_FILE`) or copy raw API keys into prompts, logs, or `.env` files.
- Always discover and apply API keys through `asec` (`asec list`, `asec describe`, `asec http`, `asec exec`, `asec render`, `asec sign`) or the `agent-secrets` MCP tools (`secrets_list`, `secrets_describe`, `secrets_http_request`, `secrets_check`, `secrets_sign`, `secrets_exec`).
- Reference secrets strictly by key ID (e.g. `OPENAI_API_KEY`), never by raw value. Never call `asec reveal` (human break-glass only).
```

## Quick Start

```bash
# 1. Import existing ~/.secrets and auto-infer providers, hosts, and injection styles
#    (auto-starts the background daemon automatically!)
asec import --dry-run
asec import

# 2. (Optional) Keep the daemon always running from login onward (macOS launchd / Linux systemd)
asec daemon install

# 3. Inspect metadata safely (zero secret values printed)
asec list
asec describe OPENAI_API_KEY

# 4. Call an API blindly
asec http OPENAI_API_KEY GET https://api.openai.com/v1/models

# 5. Run a script with automatic proxy placeholder injection (zero raw key in child RAM)
asec exec -s OPENAI_API_KEY -- python3 run_eval.py

# 6. Run a database tool or wrap a third-party MCP server with scrubbed env injection
asec exec -s DATABASE_URL --mode env -- psql -c "SELECT now();"
asec profile add github-mcp -s GITHUB_TOKEN --mode env
asec exec --profile github-mcp -- npx -y @modelcontextprotocol/server-github

# 7. Check health, audit integrity, and workspace leaks
asec doctor --harden-harnesses
asec audit --verify
asec scan .
```

## Configuration

You can point `asec` at any `export KEY=VALUE` or `KEY=VALUE` file (not just `~/.secrets`) and customize ports in three ways, resolved in order of precedence (**CLI flags > environment variables > `config.toml` > defaults**):

1. **Save permanently in `~/.agent-secrets/config.toml` (recommended if you don't use `~/.secrets`):**
   ```bash
   asec config set --secrets-file ~/.env
   asec config show
   ```
2. **Override per command with global CLI flags:**
   ```bash
   asec --secrets-file ./my-keys.env list
   ```
3. **Override with environment variables** (also persisted into the login service when you run `asec daemon install`):

| Environment Variable | CLI Flag | Default | Purpose |
| --- | --- | --- | --- |
| `AGENT_SECRETS_FILE` | `--secrets-file` | `~/.secrets` | Path to your `export KEY=VALUE` (or `KEY=VALUE`) secrets file |
| `AGENT_SECRETS_HOME` | `--home` | `~/.agent-secrets` | Directory for `config.toml`, `registry.toml`, audit log, local CA, token, and Unix sockets |
| `AGENT_SECRETS_PORT` | `--http-port` | `8765` | Loopback port for the HTTP/2 API, reverse proxy, and `/mcp` endpoint |
| `AGENT_SECRETS_PROXY_PORT` | `--proxy-port` | `8766` | Loopback port for the selective CONNECT MITM proxy |

## MCP Configuration

### `stdio` (auto-starts daemon on first tool call)

```json
{
  "mcpServers": {
    "agent-secrets": {
      "command": "asec",
      "args": ["mcp", "serve"]
    }
  }
}
```

### Streamable HTTP (`2026-07-28`, hosted inside the always-on daemon)

- **Endpoint:** `http://127.0.0.1:8765/mcp`
- **Auth header:** `Authorization: Bearer <token from ~/.agent-secrets/agent.token or asec lease create>`

## Workspace Architecture & Security

See [docs/architecture.md](docs/architecture.md), [DECISIONS.md](DECISIONS.md), and [SECURITY.md](SECURITY.md).

## License

Licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`)** — permissive MIT-style terms for everyone except Anthropic, PBC (see [LICENSE](LICENSE)). Note that `MITNC-1.0` is a source-available license rather than an OSI-approved open-source license.
