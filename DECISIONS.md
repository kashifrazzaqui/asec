# Decisions

## 2026-12-18 — Rust Monorepo Workspace Architecture
**Decided by:** User  
**Chosen:** Rust Cargo workspace with decoupled libraries under `/libs/*` and a single binary crate (`apps/asec`, shipping both `asec` and `agent-secrets`)  
**Alternatives:** Go single binary; TypeScript (Bun/Node) monorepo  
**Why:** Rust gives a single fast-starting native binary (important for CLI/MCP stdio invocations), explicit memory zeroization (`zeroize`/`secrecy`), low always-on daemon memory footprint, and compile-time isolation between crates (`secrets-policy` and `secrets-mcp` cannot even import `secrets-store`).  
**Trade-offs:** Higher initial implementation complexity for HTTP/2 MITM proxying compared to Go's `net/http` stdlib.  
**Revisit if:** Team contributors need rapid JS-only plugins or Go ecosystem bindings.

---

## 2026-12-18 — `~/.secrets` Direct Custody Without Encrypted Vault Migration
**Decided by:** User  
**Chosen:** Keep `~/.secrets` (`0600`, POSIX `export KEY=VALUE`) as the sole source of truth for secret values, with live file watching and atomic `0600` temp-file+rename writes, paired with a separate non-secret `registry.toml` metadata store  
**Alternatives:** Stage B AES-256-GCM encrypted vault + macOS Keychain/TouchID; Stage C dedicated `_agentsecrets` LaunchDaemon user  
**Why:** Preserves 100% compatibility with existing shell scripts and `.zshrc`, eliminates Keychain/unlock ceremony, and directly serves the goal of healthy everyday agent hygiene (keeping secrets out of LLM contexts, transcripts, git repos, and `mcp.json`). Optional harness deny rules and a macOS Seatbelt wrapper remain available when extra file isolation is wanted.  
**Trade-offs:** An unsandboxed local shell running under the same macOS UID can still read `~/.secrets` directly.  
**Revisit if:** Threat model expands to defending against actively malicious/hostile local processes on the same user account.

---

## 2026-12-18 — HTTP/2 First with Automatic HTTP/1.1 Fallback (Not HTTP/3)
**Decided by:** Agent  
**Chosen:** HTTP/2 (`h2c` + HTTP/1.1 auto-detect locally via `hyper-util`; TLS ALPN `h2` + HTTP/1.1 fallback upstream and in CONNECT MITM via `hyper`/`reqwest`/`rustls`)  
**Alternatives:** HTTP/1.1 only; HTTP/3 (QUIC) via `reqwest --cfg reqwest_unstable` / `h3` + `quinn`  
**Why:** Local Unix domain sockets and `127.0.0.1` loopback have zero packet loss, so QUIC/UDP adds TLS + framing overhead with no latency gain, whereas HTTP/2 multiplexes concurrent agent calls over one connection cleanly. Upstream in Rust, `reqwest`'s `http3` feature is still unstable/experimental (`--cfg reqwest_unstable`) and many SaaS API gateways do not reliably serve QUIC.  
**Trade-offs:** Does not use QUIC on lossy public networks yet.  
**Revisit if:** Rust `reqwest`/`hyper` stabilizes first-class HTTP/3 and upstream API providers adopt QUIC broadly.

---

## 2026-12-18 — Three HTTP Injection Modes in v1
**Decided by:** User  
**Chosen:** Ship Direct HTTP Broker (`POST /v1/http`), Local Reverse Proxy (`/v1/proxy/{id}/...`), and Selective CONNECT MITM Proxy (`HTTPS_PROXY` + session-bound placeholder swapping on allowlisted hosts) all in v1  
**Alternatives:** Direct HTTP Broker + Reverse Proxy only (deferring CONNECT MITM to Phase 2)  
**Why:** Covers direct agent/MCP API calls, `base_url`-configurable SDKs without TLS CA friction, AND stubborn CLIs/SDKs with hardcoded HTTPS URLs from day one. Limiting MITM strictly to allowlisted hosts (raw TCP tunnel for all other domains) avoids breaking certificate pinning elsewhere.  
**Trade-offs:** Requires generating and passing a local CA bundle (`SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`) for CONNECT MITM sessions.  
**Revisit if:** Maintenance cost of local TLS MITM outweighs hardcoded-URL SDK usage.

---

## 2026-12-18 — Low-Friction Healthy-Defaults `exec` & Rules-Only Automatic Enforcement
**Decided by:** User  
**Chosen:** `exec` defaults to proxy/placeholder mode for HTTP-bound secrets and allows smooth `--mode env|file|fd` with multi-variant output scrubbing and audit logging for non-HTTP tools/tests/MCP wrappers (with optional per-secret lockouts); v1 uses automatic rules-only enforcement with no interactive approval popups  
**Alternatives:** Hard command allowlist lockout for all raw `exec` calls; live interactive HITL popups on sensitive keys  
**Why:** Agents are trusted collaborators rather than active adversaries; the goal is effortless healthy practices that never stall unattended or multi-step agent runs, while keeping full auditability, host allowlists, scrubbing, and an instant `panic` killswitch.  
**Trade-offs:** Raw-env subprocesses can theoretically transform and print secrets if a prompt-injected script actively tries to bypass output scrubbing (mitigated by defaulting HTTP keys to proxy mode and offering per-secret `allow_raw_exec = false`).  
**Revisit if:** Used with untrusted third-party agent plugins requiring per-action human approval.

---

## 2026-12-18 — Core External Dependencies (Two-Candidate Comparisons)
**Decided by:** Agent  
**Chosen:**
1. **MCP SDK:** `rmcp` v3.16 (`modelcontextprotocol/rust-sdk`, Apache-2.0) over hand-rolled JSON-RPC 2.0.
   - *Why:* Official MCP Rust SDK natively supporting latest `2026-07-28` (`server/discover`, stateless `_meta`, `subscriptions/listen`, `Mcp-Method`/`Mcp-Name`, `outputSchema`, annotations) plus backward compatibility with `2025-11-25`/`2025-06-18` and both `stdio` and Axum `StreamableHttpService`.
   - *Strongest counter-argument:* Larger dependency tree (`schemars`, `rmcp-macros`) and faster major-version churn than a tiny custom JSON-RPC server.
2. **HTTP Server & Proxy Stack:** `axum` 0.8 + `hyper` 1 + `hyper-util` 0.1 + `reqwest` 0.13 (all MIT/Apache-2.0) over `actix-web` + `awc` or `pingora`.
   - *Why:* Unified Tokio/Hyper v1 ecosystem shared directly with `rmcp`'s `StreamableHttpService`, native HTTP/2 + HTTP/1.1 auto-detection (`hyper-util::server::conn::auto`), clean UDS + TCP listeners, and `rustls` `aws-lc-rs` alignment.
   - *Strongest counter-argument:* `hyper` v1 low-level CONNECT MITM wiring requires more explicit boilerplate than Go's `httputil.ReverseProxy` or `pingora`.
3. **TLS & Dynamic Leaf Certs:** `rustls` 0.23 + `tokio-rustls` 0.26 + `rcgen` 0.14 (`aws_lc_rs`, MIT/Apache-2.0) over `openssl` (`native-tls`).
   - *Why:* Pure-Rust/consistent `aws-lc-rs` crypto provider across `reqwest`, `tokio-rustls`, and `rcgen`; avoids macOS system OpenSSL/LibreSSL linking pitfalls and supports dynamic leaf cert generation with `h2`/`http/1.1` ALPN cleanly.
   - *Strongest counter-argument:* `aws-lc-sys` adds a C/CMake build step on first compile (mitigated by fast cached incremental builds).
4. **Secret Memory Hygiene:** `secrecy` 0.10 + `zeroize` 1.8 (MIT/Apache-2.0) over raw `String`.
   - *Why:* Prevents accidental `Debug`/`Display` logging of secret values at compile time and zeros memory buffers on drop.
   - *Strongest counter-argument:* Minor ergonomics overhead calling `.expose_secret()` strictly at injection sites.
5. **Filesystem Watching:** `notify` 9.0 (`macos_kqueue`, CC0-1.0) over manual polling loop.
   - *Why:* Event-driven live reload of `~/.secrets` and `registry.toml` with low idle CPU; `kqueue` avoids CoreServices FSEvents ObjC overhead for single-file/directory watches.
   - *Strongest counter-argument:* Atomic file renames require watching the parent directory rather than just the inode (explicitly handled in `secrets-store`).  
**Trade-offs:** First cold compile builds `aws-lc-sys`, `rmcp`, and `axum`; incremental builds remain fast.  
**Revisit if:** Any crate drops maintenance or introduces unacceptable compile times.

---

## 2026-12-18 — Always-On + Race-Free Auto-Start Daemon Architecture
**Decided by:** User  
**Chosen:** Single binary (`asec` / `agent-secrets`) serving both CLI client and background daemon (`asec daemon run`), with automatic `flock`-locked detached auto-start on first command use AND `asec daemon install` (`launchd` LaunchAgent) for persistent availability from login  
**Alternatives:** Separate `agent-secretsd` binary requiring manual startup; stateless per-invocation CLI with no daemon  
**Why:** Keeps one lightweight daemon hosting the Agent HTTP API, Reverse Proxy, Selective CONNECT MITM Proxy, and Streamable HTTP MCP endpoint (`/mcp`) with live `~/.secrets` reload, zero manual startup friction, and short macOS-safe UDS paths (`~/.agent-secrets/run/*.sock`, well under the 104-byte `sun_path` limit).  
**Trade-offs:** Requires careful lock/socket-staleness handling and bounded startup health checks (3s timeout).  
**Revisit if:** Ported to Windows (would use named pipes instead of UDS + `flock`).

---

## 2026-12-20 — Server-Side Enforcement for Profiles, Render, Git Credentials, and MCP Leases
**Decided by:** User  
**Chosen:** Route `asec exec --profile`, `asec render` (`/v1/render`), `asec git-credential` (`/admin/v1/git-credential` on Admin UDS only), and per-request MCP HTTP lease tokens through the daemon so all access checks, `allowed_commands`, panic lock, and audit logging happen in one place; bind reverse-proxy placeholders strictly to their exact `secret_id` (supporting custom SDK headers like `x-api-key`)  
**Alternatives:** Client-side profile/render/git-credential handling; ignoring leases on `/mcp`  
**Why:** Prevents cross-secret placeholder reuse, stops scoped MCP leases from escalating to all secrets, guarantees `allowed_commands` cannot be bypassed via CLI or stdio MCP, and ensures `asec panic` and audit logging cover `render` and `git-credential` uniformly.  
**Trade-offs:** `asec render` and `asec git-credential` auto-start/require the local daemon rather than reading `~/.secrets` directly.  
**Revisit if:** A purely daemonless offline CLI mode is ever required.

---

## 2026-12-20 — Source-Available `MITNC-1.0` License
**Decided by:** User  
**Chosen:** License the repository under **MIT + NO CLAUDE License (`MITNC-1.0`)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`), configured via `license-file = "LICENSE"` in Cargo workspace metadata  
**Alternatives:** Standard OSI-approved MIT or Apache-2.0 license  
**Why:** User preference to grant MIT-style permissions to independent developers and companies while excluding Anthropic, PBC and its models/crawlers.  
**Trade-offs:** `MITNC-1.0` is source-available rather than OSI-approved open source; GitHub displays it as a custom license and some enterprise dependency scanners flag non-OSI `license-file` entries.  
**Revisit if:** Broad enterprise adoption or crates.io/ecosystem distribution requires an OSI-approved SPDX license.

---

## 2026-12-24 — Strictly In-Memory `--cloud-sidecar` Mode, Rolling SSE Scrubber, and Ephemeral Cloud Session APIs
**Decided by:** User  
**Chosen:** Add pure in-memory backends across `secrets-store`, `secrets-registry`, `secrets-audit`, and `secrets-proxy` (`LocalCa`), a zero-latency prefix-aware rolling `StreamScrubber` for chunked/SSE reverse-proxy responses, configurable `allowed_gateway_hosts` (supporting IPv6 6PN/TAP gateway addresses while still unconditionally rejecting browser `Origin` headers), atomic session seed/rotate/wipe Admin APIs (`POST /admin/v1/sessions`, `PUT /admin/v1/sessions/{id}/secrets/{key}`, `DELETE /admin/v1/sessions/{id}`), and `asec daemon run --cloud-sidecar` with fail-closed Admin Bearer auth (or `0600` UDS), `/healthz` readiness (`503` while panic-locked), and runtime-toggleable live debug & SSE audit streaming.  
**Alternatives:** Mount a tmpfs `~/.secrets` file inside each cloud host; run a separate cloud-only broker binary; buffer full SSE responses before scrubbing.  
**Why:** Running `asec` outside each cloud Firecracker microVM lets the VM hold only opaque `as_ph_...` placeholders while real API keys and short-lived OAuth tokens stay purely in host RAM (zero disk writes, zeroized on wipe/expiry/drop), live secret rotation updates tokens in place without restarting in-VM daemons, and keeping one shared library core lets desktop apps like `kcode` embed the same crates later.  
**Trade-offs:** In-memory audit logs use a bounded ring buffer (anchored hash chain preserves verification across eviction) and lose state on sidecar restart unless streamed off-host via `/admin/v1/audit/stream`.  
**Revisit if:** Multi-tenant shared sidecars ever need per-tenant secret key namespacing instead of one sidecar (or disjoint secret IDs) per microVM.
