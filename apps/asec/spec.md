# `asec` (`agent-secrets`) CLI Spec

## Purpose
Single static native binary shipping both `asec` and `agent-secrets` entrypoints, providing:
- Agent-safe commands (discover, blind HTTP, scoped `exec`, `render`, `sign`, `check`, `env`, `mcp serve`) that auto-start the local daemon on first use and never print raw secret values.
- Human/admin lifecycle and metadata commands (`daemon`, `import`, `add`/`set`/`rotate`/`rollback`, `disable`/`enable`/`deprecate`/`revoke`/`rm`, `meta`, `policy`, `profile`, `lease`, `panic`/`unpanic`, `audit`, `doctor`, `scan`, `sandbox`, `reveal`, `git-credential`).

## Safety Rules
- Secret values are NEVER accepted as CLI arguments (avoiding shell history and `ps` exposure); they are read exclusively from stdin or a non-echoing TTY prompt.
- `mcp serve --transport stdio` sends all logs strictly to `stderr` so `stdout` stays a clean JSON-RPC byte stream.
