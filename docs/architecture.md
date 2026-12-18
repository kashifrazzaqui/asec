# `agent-secrets` Architecture

## Overview

`agent-secrets` (`asec`) is a local, single-binary Rust credential broker for AI coding agents and harnesses. It keeps raw secret values in `~/.secrets` (`0600`, POSIX `export KEY=VALUE`), stores non-secret metadata and host/mode policies separately in `~/.agent-secrets/registry.toml`, and serves three unified interfaces from one lightweight background daemon:

1. **CLI (`asec` / `agent-secrets`)** — auto-starts the daemon on first use over a `0600` Unix Domain Socket.
2. **HTTP API & Proxies (`127.0.0.1:8765` + UDS, HTTP/2 + HTTP/1.1)** — Direct HTTP Broker (`POST /v1/http`), Local Reverse Proxy (`/v1/proxy/{id}/...`), Blind Signer (`POST /v1/sign`), and Selective CONNECT MITM Proxy (`127.0.0.1:8766`).
3. **MCP Server (`2026-07-28` via `rmcp` v3)** — embedded Streamable HTTP at `http://127.0.0.1:8765/mcp` plus `asec mcp serve` (`stdio` or standalone HTTP).

## Crate Dependency Graph (Compile-Time Isolation)

```text
Layer 0 (no internal deps):
  secrets-store      ~/.secrets parser, atomic 0600 writer, live watch, zeroized SecretString
  secrets-registry   Non-secret registry.toml, provider auto-inference, leases, profiles
  secrets-scrubber   Multi-variant output/response scrubber (raw, base64, hex, URL, JSON) + leak scanner
  secrets-audit      Append-only hash-chained JSONL audit log + verifier

Layer 1 (PDP — ZERO dependency on secrets-store):
  secrets-policy     Evaluates host/method/path/mode/lease rules using registry metadata only

Layer 2 (CDP — injection & execution engines):
  secrets-proxy      Direct HTTP Broker, Reverse Proxy, Selective CONNECT MITM Proxy,
                     Blind HMAC/JWT Signer, Scoped Exec Runner, Ephemeral Template Renderer

Layer 3 (MCP — ZERO dependency on secrets-store):
  secrets-mcp        MCP 2026-07-28 ServerHandler (rmcp v3) over an abstract BrokerBackend trait

Layer 4 (Runtime & Transports):
  secrets-daemon     Always-on + flock auto-start daemon, UDS + 127.0.0.1 HTTP/2+1.1 servers,
                     Admin UDS control plane vs Agent data plane, launchd LaunchAgent installer

Layer 5 (Binary):
  apps/asec          CLI (`asec` and `agent-secrets`), doctor, scan, sandbox wrapper
```

### Compile-Time Security Invariants

- **`secrets-policy` cannot import `secrets-store`:** Policy evaluation (PDP) never handles raw secret bytes (IETF CB4A separation).
- **`secrets-mcp` cannot import `secrets-store`:** MCP tools and resources physically cannot read `~/.secrets` or return raw secret values.
- **Admin vs. Agent Plane Split:** Secret writes (`add`, `set`, `rotate`, `rm`), policy edits, lease management, `panic`, and human break-glass `reveal` are served **only** on the `0600` Admin Unix socket (`~/.agent-secrets/run/admin.sock`) — never bound to TCP.
- **Browser CSRF / DNS Rebinding Hardening:** The loopback Agent TCP listener (`127.0.0.1:8765`) validates the `Host` header (`127.0.0.1` / `localhost`), rejects any request containing a browser `Origin` header (`403`), and requires a Bearer token (scoped lease or local `0600` default agent token).
