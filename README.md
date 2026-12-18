# `agent-secrets` (`asec`)

Local, single-binary Rust credential broker (**CLI**, **HTTP/2 API + Reverse/MITM Proxy**, and **MCP `2026-07-28` server**) that lets AI coding agents and harnesses safely discover and apply API keys stored in `~/.secrets` without ever seeing raw secret values.

## Key Capabilities

- **`~/.secrets` Native Custody:** Reads, live-watches, and atomically updates (`0600`) your existing `~/.secrets` (`export KEY=VALUE`) file — zero breakage to shell scripts or `.zshrc`.
- **Separated Non-Secret Metadata & Policy (`~/.agent-secrets/registry.toml`):** Stores descriptions, provider tags, fail-closed `allowed_hosts`, method/path rules, injection styles, healthchecks, and rotation metadata completely outside `~/.secrets`.
- **Three Blind HTTP Injection Modes (HTTP/2 + HTTP/1.1):**
  1. **Direct HTTP Broker** (`asec http` / `POST /v1/http` / MCP `secrets_http_request`) supporting 7+ injection styles (`bearer`, `header`, `basic`, `basic_secret`, `query`, `json_body`, `form_body`, `hmac_sig`), cross-host redirect protection, and multi-variant response scrubbing.
  2. **Local Reverse Proxy** (`http://127.0.0.1:8765/v1/proxy/{KEY}/...`) for drop-in SDK `base_url` usage with streaming SSE support and zero CA-cert setup.
  3. **Selective CONNECT MITM Proxy** (`http://127.0.0.1:8766`) that intercepts **only** allowlisted hosts (HTTP/2 + HTTP/1.1 ALPN), swaps session-bound placeholders (`as_ph_...`) on the wire, and passes all other HTTPS traffic through raw TCP untouched.
- **Discreet Non-HTTP & Developer Workflows:**
  - `asec exec` — placeholder proxy mode automatically for HTTP-bound secrets, smooth `--mode env|file|fd` with stdout/stderr scrubbing for databases, tests, and wrapping third-party MCP servers (`mcp.json`).
  - `asec render` — renders `{{secret:KEY}}` templates into ephemeral `0600` temp files deleted immediately on exit.
  - `asec sign` — blind HMAC-SHA256 / HMAC-SHA512 / HS256 JWT signing.
  - `asec git-credential` — host-scoped `git` credential helper.
- **MCP `2026-07-28` Server (`rmcp` v3):** Both `stdio` (`asec mcp serve`) and always-on Streamable HTTP (`http://127.0.0.1:8765/mcp`) with `server/discover`, stateless `_meta`, `subscriptions/listen` live catalog updates, JSON Schema 2020-12 `outputSchema`, `ToolAnnotations`, and backward compatibility for `2025-11-25`/`2025-06-18` clients.
- **Always-On + Auto-Starting Daemon:** Automatically starts in the background (race-free `flock`) the first time any command is run; run `asec daemon install` to install a macOS `launchd` LaunchAgent for persistent availability from login.
- **Lifecycle & Security Hygiene:** Auto-inferring `import`, `rotate` with pre-commit healthcheck + `rollback`, `disable`/`deprecate`/`revoke`, scoped TTL `lease` tokens, instant `panic` killswitch, SHA-256 hash-chained `audit` log, `scan` leak detector, `doctor`, and optional macOS Seatbelt `sandbox` wrapper.

## Install

```bash
cargo install --path apps/asec
```

Installs both `asec` and `agent-secrets`.

## Quick Start

```bash
# 1. Import existing ~/.secrets and auto-infer providers, hosts, and injection styles
#    (auto-starts the background daemon automatically!)
asec import --dry-run
asec import

# 2. (Optional) Keep the daemon always running from login onward on macOS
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

## Workspace Architecture

See [docs/architecture.md](docs/architecture.md) and [DECISIONS.md](DECISIONS.md).
