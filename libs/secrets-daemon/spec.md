# `secrets-daemon` Spec

## Purpose
Runs the always-on and auto-starting local broker daemon hosting:
1. **Agent Unix Domain Socket** (`agent.sock`, `0600`, HTTP/2 `h2c` + HTTP/1.1)
2. **Agent Loopback TCP** (`127.0.0.1:8765`, HTTP/2 `h2c` + HTTP/1.1, Host/Origin CSRF & DNS-rebinding hardened, Bearer token protected) — serves `/v1/*` API (including `/v1/render`, `/v1/auth/verify`, and server-side profile `allowed_commands` enforcement), `/v1/proxy/{id}/{*tail}` reverse proxy (with exact secret-bound placeholder validation across Bearer and custom SDK headers), and Streamable HTTP MCP `2026-07-28` at `/mcp` (with per-request scoped lease enforcement)
3. **Admin Unix Domain Socket** (`admin.sock`, `0600`, never bound to TCP) — serves `/admin/v1/*` lifecycle, policy, lease, panic, `git-credential`, and break-glass reveal endpoints
4. **Selective CONNECT MITM Proxy** (`127.0.0.1:8766`, HTTP/2 + HTTP/1.1 ALPN on allowlisted hosts, raw TCP passthrough otherwise)

## Lifecycle Guarantees
- Race-free `flock` auto-start on first CLI/MCP invocation with bounded 3s readiness timeout.
- Live `notify` file watching on `~/.secrets` and `registry.toml` broadcasting updates to MCP `subscriptions/listen` subscribers.
- macOS `launchd` LaunchAgent and Linux `systemd --user` service install/uninstall for always-on availability from login.
