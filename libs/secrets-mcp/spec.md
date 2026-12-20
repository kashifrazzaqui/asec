# `secrets-mcp` Spec

## Purpose
Implements the Model Context Protocol (**MCP `2026-07-28`** with backward compatibility for `2025-11-25` / `2025-06-18`) server using the official Rust SDK (`rmcp` v3.x) over both `stdio` and Streamable HTTP.

## Compile-Time Security Invariant
- `secrets-mcp` has **zero dependency** on `secrets-store` and communicates exclusively through the zero-raw-secret `McpBrokerBackend` trait (forwarding per-request `McpRequestAuth` Bearer/lease headers from HTTP transport).
- Exposes **no** `get_secret`, `reveal`, `export`, or policy-mutation tool.

## MCP Surface
- **Protocol:** Targets `2026-07-28` (`server/discover`, stateless per-request `_meta`, `Mcp-Method`/`Mcp-Name` routing headers, `subscriptions/listen` live catalog change notifications, JSON Schema 2020-12 `inputSchema` + `outputSchema`, `ToolAnnotations`).
- **Resources:**
  - `secrets://catalog` — JSON catalog of secret metadata (never values).
  - `secrets://profiles` — JSON catalog of named `exec` profiles.
- **Tools:**
  - `secrets_list` `[readOnlyHint: true]`
  - `secrets_describe` `[readOnlyHint: true]`
  - `secrets_http_request` `[openWorldHint: true]`
  - `secrets_check` `[readOnlyHint: true, idempotentHint: true]`
  - `secrets_sign` `[readOnlyHint: true, idempotentHint: true]`
  - `secrets_exec` (runs a named profile with scrubbed output)
  - `secrets_audit_recent` `[readOnlyHint: true]`
