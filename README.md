# MCPBunker

**Zero-dependency local MCP firewall, 80–90% lazy-schema token pruner, canary secret vault, and live trace UI for Claude Code, Cursor, Claude Desktop, and VS Code.**

[![CI](https://github.com/seifeddineamireche/mcpbunker/actions/workflows/ci.yml/badge.svg)](https://github.com/seifeddineamireche/mcpbunker/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](https://github.com/seifeddineamireche/mcpbunker/blob/main/LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen.svg)](https://nodejs.org)
[![Runtime Dependencies: 0](https://img.shields.io/badge/runtime%20dependencies-0-success.svg)](https://github.com/seifeddineamireche/mcpbunker/blob/main/package.json)

Connecting multiple MCP servers to an AI coding agent solves tool integration—and immediately creates two painful problems:

1. **Schema context bloat:** 25–80 upstream tools get injected into *every single prompt turn*, burning thousands of tokens before you ask a question.
2. **Unfiltered local execution:** A single prompt-injected webpage, issue comment, or silent upstream tool mutation ("rug-pull") can run `DROP TABLE`, execute `rm -rf`, hit `169.254.169.254`, read `~/.ssh` / `.env`, or exfiltrate credentials across MCP servers.

**MCPBunker** sits transparently over local `stdio` between your MCP client and your upstream MCP servers. Zero cloud signup, zero Docker daemon required, zero runtime npm dependencies.

---

## Before & After: Schema Token Compression

When upstream servers expose `>= 6` tools (configurable via `lazy.thresholdTools`), MCPBunker compresses the entire upstream tool catalog into **3 compact meta-tools** so the agent discovers schemas on demand instead of paying full schema tax on every turn:

| Setup | Tools Sent Every Turn | Estimated Schema Tokens / Turn | Reduction |
| :--- | :---: | :---: | :---: |
| **Without MCPBunker** (25 upstream tools across Postgres, GitHub, Filesystem, Browser) | 25 full JSON schemas | ~4,800–6,200 tokens | Baseline |
| **With MCPBunker Lazy Router** | 3 compact meta-tools | ~330 tokens | **~93–95% fewer tokens** |

> Estimates measure initial per-turn `tools/list` JSON schema overhead using MCPBunker's built-in heuristic (`estimateJsonTokens`, ~4 chars/token). Savings scale with tool count and schema verbosity: note that `mcpbunker wrap` wraps each client server entry individually (pruning each server that exposes `>= lazy.thresholdTools` tools), whereas aggregating multiple servers in `mcpbunker.config.json` collapses all of them into **3 meta-tools total**. Inspect exact live counts in the local `--ui` dashboard or via `proxy.getStats().tokenSavings`.

---

## 30-Second Quickstart

### 1. Install

```bash
npm install -g mcpbunker
```

This installs the `mcpbunker` command from [npm](https://www.npmjs.com/package/mcpbunker). It needs Node.js 20 or later.

### 2. Wrap your existing MCP client config in one command

MCPBunker auto-discovers and wraps **Claude Code**, **Claude Desktop**, **Cursor**, and **VS Code** configs safely (creating a `.mcpbunker.bak` backup, preserving unrelated keys, `env`, `envFile`, `inputs`, and `"type": "stdio"`, and skipping remote HTTP/SSE servers):

```bash
# Preview changes without writing
mcpbunker wrap .mcp.json --preset filesystem --dry-run

# Wrap a specific client config (Claude Code, Cursor, VS Code, or Claude Desktop)
mcpbunker wrap .mcp.json --preset filesystem

# Or auto-discover all local client configs in the current repo & user home
mcpbunker wrap --auto --readonly

# Revert cleanly at any time
mcpbunker unwrap .mcp.json
```

The wrapped servers start through `npx` with the exact version that you installed (`mcpbunker@<version>`), so a config that you share also works for people who did not install MCPBunker. Pass `--bin <path>` to start an installed copy instead.

Supported client configuration files:

| MCP Client | Project / Workspace Config | User / Global Config | Server Key |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `<cwd>/.mcp.json` | `~/.claude.json` (`mcpServers` + `projects[cwd].mcpServers`) | `mcpServers` |
| **Claude Desktop** | — | macOS `~/Library/Application Support/Claude/claude_desktop_config.json`<br>Windows `%APPDATA%\Claude\claude_desktop_config.json`<br>Linux `~/.config/Claude/claude_desktop_config.json` | `mcpServers` |
| **Cursor** | `<cwd>/.cursor/mcp.json` | `~/.cursor/mcp.json` | `mcpServers` |
| **VS Code** | `<cwd>/.vscode/mcp.json` | macOS `~/Library/Application Support/Code/User/mcp.json`<br>Windows `%APPDATA%\Code\User\mcp.json`<br>Linux `~/.config/Code/User/mcp.json` | `servers` |
| **Gemini CLI** | `<cwd>/.gemini/settings.json` | `~/.gemini/settings.json` | `mcpServers` |

### 3. Wrap a single MCP server inline

```bash
# Example: protect the official filesystem MCP server with live trace UI
mcpbunker proxy \
  --name fs \
  --preset filesystem \
  --allow-path ./src \
  --ui \
  -- npx -y @modelcontextprotocol/server-filesystem@2025.7.1 ./src

# Example: protect a custom SQL MCP server with a server-scoped vault secret
mcpbunker proxy \
  --name db \
  --preset postgres \
  --secret DB_URL=DATABASE_URL@db \
  -- node ./my-sql-mcp-server.js
```

### 4. Aggregate multiple servers with `mcpbunker.config.json`

```bash
mcpbunker init
mcpbunker proxy --config mcpbunker.config.json --ui
```

When `--ui` is enabled, MCPBunker prints the loopback trace URL to `stderr` (keeping `stdout` 100% pure JSON-RPC NDJSON):

```text
[mcpbunker] Live local trace dashboard: http://127.0.0.1:4318
```

---

## How MCPBunker Compares

*Comparison of capabilities across MCP gateways and firewalls (as of late 2026).*

| Capability | MCPBunker | Docker MCP Gateway | MetaMCP | Native Client Tool Search | Standalone Firewalls |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Zero runtime deps / single `npx` stdio proxy** | Yes | Requires Docker | Requires DB/Docker | Built into client | Varies |
| **Client-agnostic lazy schema pruning (80–90% savings)** | Yes (all 4 clients) | Partial | Yes | Single-client only | No |
| **Argument-level firewall (SQL, Shell, Paths, SSRF)** | Yes | Basic | No | No | Yes |
| **Tool schema SHA-256 rug-pull pinning** | Yes | No | No | No | Some |
| **Prompt-injection screening on tool descriptions** | Yes | No | No | No | Some |
| **Canary Secret Vault + cross-server exfil blocking** | Yes | Secrets only | No | No | No |
| **Loopback live trace UI (zero external CDNs)** | Yes (`--ui`) | Desktop UI | Web UI | No | Varies |
| **One-command wrap/unwrap for 4 major MCP clients** | Yes | Partial | Manual | N/A | Manual |

---

## The 4 Pillars of MCPBunker

### 1. Lazy-Schema Pruner
Once total upstream tools reach `lazy.thresholdTools` (default `6`), MCPBunker replaces the raw tool list with 3 lightweight meta-tools:
- **`bunker_search_tools`** — searches upstream tools by keyword/server/parameter names and returns ranked summaries with truncated descriptions (`maxDescriptionChars`).
- **`bunker_describe_tool`** — fetches the full `inputSchema`, `outputSchema`, and annotations for a single tool on demand.
- **`bunker_call_tool`** — invokes a discovered tool with JSON arguments—still passing through the full Policy Firewall and Canary Vault.

Disable lazy routing per-invocation with `--no-lazy` or in config via `"lazy": { "enabled": false }`.

### 2. Argument Firewall & Rug-Pull Pinning
Every `tools/list` response and every `tools/call` invocation passes through the deterministic policy engine (using a polynomial-time `O(n * m)` glob matcher immune to ReDoS):
- **Destructive SQL protection (`blockDestructiveSql`):** Uses a single-pass SQL lexer and deterministic pattern engine to strip ANSI comments (`--`, `/* ... */`), unwrap MySQL conditional comments (`/*!50000 ... */`), and block `DROP`, `TRUNCATE`, `DELETE FROM`, `ALTER`, `GRANT`/`REVOKE`, `EXEC`/`EXECUTE`, `COPY ... TO/FROM PROGRAM`, `INTO OUTFILE`/`DUMPFILE`, and stacked SQL statements. In a shell command it also reads the SQL that a database client gets in quotes (`psql -c "DROP TABLE users"`).
- **Dangerous shell protection (`blockDangerousShell`):** Blocks `rm -rf`, `curl | sh`, `wget | python`, PowerShell `iwr | iex` and `-EncodedCommand`, `mkfs`, `dd if=`, `chmod 777`, fork bombs, `nc -e`, `/dev/tcp`, sensitive command substitutions (`$(...)` / backticks), raw block device overwrites (`> /dev/sd*`), and commands that delete a database (`dropdb`, `mysqladmin drop`, `redis-cli FLUSHALL`).
- **Filesystem path jail & sensitive path denylist (`allowedPaths`, `deniedPaths`):** Decodes percent-encoded traversal (`%2e%2e`) and `file://` URIs, enforces `allowedPaths` roots, and blocks `/etc`, `/root`, the `.ssh`, `.aws`, `.gnupg` and `.kube` folders of every user (also written as `$HOME/.ssh` or `%USERPROFILE%\.ssh`), `**/.env`, `**/.env.*`, and the private keys `id_rsa`, `id_ed25519`, `id_ecdsa` and `id_dsa`.
- **Split commands:** A command that comes in pieces, such as `{ "command": "rm", "args": ["-rf", "/"] }`, is put back on one line before it is judged.
- **Stored text is not a command (`inspectTextContent`):** Arguments that hold prose or file text (`content`, `body`, `title`, `description`, ...) are not searched for SQL, shell commands, paths or addresses, because an ordinary README or source file is full of them. The path of the file, your `argDenyRules` (unless they set `"storedText": false`), an explicit `allowedHosts` list and the Canary Vault still apply. The text is searched after all when the name of the tool or server says that it may run it (`run_shell`, `execute_sql`, a server named `postgres`), with the `strict` preset, and with `"inspectTextContent": true`.
- **SSRF & private IP blocking (`blockPrivateIps`, `allowedHosts`):** Blocks loopback, RFC1918, link-local, CGNAT/Alibaba IMDS, cloud metadata hostnames (`169.254.169.254`, `metadata.google.internal`, `metadata.azure.internal`), octal/hex/integer IPv4 encodings, and IPv6 local/mapped/NAT64/ULA (`::1`, `::ffff:127.0.0.1`, `fd00:ec2::254`, `fe80::/10`) addresses, with or without a scheme (`localhost:3000`, `curl 169.254.169.254/...`).
- **Read-only mode (`--readonly`):** Enforces read-only access using MCP tool annotations (`readOnlyHint`, `destructiveHint`) plus mutating tool-name heuristics (`create_commit` is blocked, `get_commit` is not).
- **Custom regex rules (`argDenyRules`):** Scope custom regex blocks to any tool glob pattern and optional argument path glob (matched against full dot-path or leaf property name). A rule that names an argument also reads numbers and `true` / `false`: `{ "toolPattern": "*push*", "argPath": "force", "denyPattern": "^true$", "reason": "No force push" }`. Patterns ignore the case of letters, unless the rule sets `"caseSensitive": true`.
- **Sliding-window rate limiter (`maxCallsPerMinute`):** Prevents runaway agent tool loops with per-`server:tool` and aggregate global caps (default `120` calls/min).
- **Tool schema SHA-256 pinning (`pinToolHashes`, `--hash-pins`):** Canonicalizes and hashes upstream tool definitions to detect cross-session mutations (via `hashPinFile`) and mid-session mutations (on upstream `tools/list_changed` refreshes), quarantining modified tools.
- **Tool-description prompt-injection screening (`blockPromptInjectionInDescriptions`):** Detects hidden Unicode/bidi/tag characters (`U+200B`, `U+202A–U+202E`, `U+E0000–U+E007F`) and covert override/exfiltration directives (`<IMPORTANT>`, `ignore previous instructions`, `silently ...`, `do not tell the user`) in upstream tool descriptions.

These rules recognize patterns. They stop known dangerous calls and common ways to disguise them, but they are not a sandbox: give a server only the access that it needs.

### 3. Canary Secret Vault
Stop exposing live credentials to prompt-injected agents or unauthorized MCP servers:
- **Out-of-the-box in the CLI:** Declare secrets in `vault.secrets` or via `--secret NAME=ENV[@srv1,srv2]` (real values remain strictly in host environment variables):
  - **Per-server environment isolation:** MCPBunker strips configured vault env vars from unauthorized upstream child processes and injects them only when `allowedServers` permits that server.
  - **Scoped `vault://<NAME>` injection:** Upstream server `env` values or tool arguments referencing `vault://<SECRET_NAME>` are hydrated in-flight only for authorized servers and blocked if referenced by an unauthorized server.
  - **Raw-secret exfiltration blocking (`blockCanaryExfiltration`):** If any configured raw vault secret appears in tool call argument values or object keys across *any* upstream server, MCPBunker immediately blocks the call and logs a `canary_trip` event.
  - **Response, error & audit scrubbing (`scrubResponses`):** Any leaked vault secret, canary token, or high-confidence credential pattern (PEM private keys, AWS `AKIA`, GitHub `ghp_`/`github_pat_`, Anthropic `sk-ant-`, OpenAI `sk-proj-`, Stripe `sk_live_`, Google `AIza`, Slack `xox*`) returned by an upstream server—or appearing in errors or audit payloads—is replaced with `[REDACTED_BY_MCPBUNKER]` before reaching the model.
- **Decoy canary tokens (`vault.getCanaryMap()`):** MCPBunker also generates a unique decoy token (`bkr_canary_<name>_<hex>`) per secret. Programmatic callers and agent harnesses can retrieve these decoys via `vault.getCanaryMap()` to seed prompts or honeyfiles; if a compromised model attempts to exfiltrate any decoy canary token through any upstream tool argument or key, MCPBunker trips the wire, blocks the call, and records a `canary_trip` event.

### 4. Live Local Trace UI & NDJSON Audit Trail
Pass `--ui` (or set `"dashboard": { "enabled": true }`) to start a zero-CDN, dark-mode local dashboard on `http://127.0.0.1:4318`:
- **Live KPI cards:** Schema Tokens Saved %, Total Calls, Blocked Attacks, Canary Trips, Redacted Responses.
- **Upstream server health pills** and filterable real-time audit event stream.
- **Hardened by default:** Strictly binds to loopback (`127.0.0.1`, `localhost`, or `::1`), validates `Host` headers against DNS rebinding (`403 Forbidden`), rejects non-loopback `Origin` and `Sec-Fetch-Site: cross-site` requests to `/api/*`, sets strict `Content-Security-Policy`, `Cross-Origin-Resource-Policy: same-origin`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and renders all dynamic data exclusively via `textContent` (zero `innerHTML`).
- **NDJSON Audit Log:** Pass `--audit-log .mcpbunker/audit.ndjson` to append structured JSON events for local inspection or SIEM ingestion.

---

## Built-in Security Presets

Run `mcpbunker presets` to list all 10 built-in presets:

| Preset | Purpose |
| :--- | :--- |
| `strict` | Maximum lockdown: read-only mode, destructive SQL/shell/SSRF blocking, 60 calls/min rate limit, tool hash pinning, prompt-injection scanning, and sensitive path denylist. |
| `readonly` | Enables read-only mode to block mutating/destructive tools and blocks destructive SQL statements. |
| `postgres` | Blocks destructive SQL DDL/DML, denies write/admin SQL tool names (`*execute*`, `*drop*`, `*migrate*`, `*truncate*`, `*alter*`), and blocks privileged Postgres file/program functions (`COPY ... TO/FROM PROGRAM`, `pg_read_file`, `lo_import`/`lo_export`). |
| `filesystem` | Denies sensitive system and credential paths (`/etc`, `/root`, `**/.ssh`, `**/.aws`, `**/.gnupg`, `**/.kube`, `~/.npmrc`, `~/.netrc`, `**/.env*`, and the private keys `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa`). |
| `github` | Denies destructive GitHub actions (repo deletion, force push, branch/ref deletion, PR merges, secret/branch-protection tampering, and `.github/workflows/` file edits). |
| `git` | Blocks git commands, in any shell tool, that lose work or rewrite history: `push --force`, `push --delete`, `reset --hard`, `clean -f`, `checkout .`, `branch -D`, `stash drop`, `filter-branch` and the like. `push --force-with-lease`, `branch -d` and `clean -n` stay allowed. Also reads the arguments of git servers, such as `force: true` and `mode: "hard"`. |
| `infra` | Blocks commands, in any shell tool, that delete servers, clusters, volumes and cloud resources: `kubectl delete`, `helm uninstall`, `terraform destroy`, `pulumi destroy`, `docker volume rm`, `docker compose down -v`, `aws ... delete-*` / `terminate-*`, `gcloud ... delete`, `az ... delete` and the like. Dry runs and `plan -destroy` stay allowed. Also denies the tools of servers that do the same (`*kubectl_delete*`, `*uninstall_helm*`, `*delete_cluster*`). |
| `stripe` | Blocks live money movement and destructive billing actions (`*create_refund*`, `*delete_*`, `*cancel_subscription*`, `*create_payout*`, `*create_transfer*`). |
| `fetch` | Enforces SSRF protection against private IPs, loopback, cloud metadata endpoints, and blocks non-HTTP(S) schemes (`file://`, `gopher://`, `dict://`, `ftp://`, `ldap://`). |
| `shell` | Blocks dangerous shell commands, raw `bash`/`sh`/`eval` invocations, credential file reads (`cat ~/.ssh`, `/etc/shadow`, `.env`), and environment dumps (`env`/`printenv`). |

Presets are **security-monotonic** and can be stacked (e.g. `--preset postgres --preset readonly` or `--preset filesystem,strict`).

---

## Dual-Era MCP Protocol Compatibility

MCPBunker supports all MCP specification revisions from the initial release through mid-2026, including the `server/discover` discovery method:
- `2026-07-28`
- `2025-11-25`
- `2025-06-18` (including rejecting unsupported JSON-RPC batch arrays cleanly)
- `2025-03-26`
- `2024-11-05`

Additional transport hardening:
- Automatic protocol-version fallback when talking to older upstream servers.
- Strict NDJSON framing with oversized line protection and automatic quarantine of stray non-JSON `stdout` noise from noisy upstream servers to `stderr`.
- Safe cross-platform spawning (resolves `npx` / `npm` on Windows directly through Node without `shell: true`, preventing command-injection vulnerabilities and Node 20+ `EINVAL` errors).

---

## CLI Reference

```text
mcpbunker proxy [options] [-- <upstream-cmd> [upstream-args...]]
  --config <file>                  Path to mcpbunker.config.json
  --name <server>                  Logical server name for inline upstream command (default: "upstream")
  --preset <name>                  Built-in security preset (repeatable or comma-separated)
  --lazy / --no-lazy               Enable or disable lazy-schema meta-router
  --readonly                       Enable read-only policy mode
  --allow-path <dir>               Restrict path arguments to directory (repeatable)
  --allow-host <host>              Restrict URL hosts to allowlist (repeatable)
  --secret <NAME=ENV[@srv1,srv2]>  Register Canary Vault secret from host env var (repeatable)
  --audit-log <file>               Append NDJSON audit events to file
  --hash-pins <file>               Persist SHA-256 tool schema pins to file
  --ui                             Start loopback live trace dashboard
  --ui-port <port>                 Dashboard port (default: 4318; implies --ui)
  --cwd <dir>                      Working directory for config/path resolution

mcpbunker wrap <config-file|--auto> [options]
  --preset <name>                  Preset(s) to bake into wrapped server args
  --readonly                       Add --readonly to wrapped server args
  --no-lazy                        Add --no-lazy to wrapped server args
  --bin <path>                     Use custom mcpbunker binary path instead of npx
  --dry-run                        Preview wrapped JSON without modifying files
  --cwd <dir>                      Project directory used for auto-discovery & ~/.claude.json

mcpbunker unwrap <config-file|--auto> [--dry-run] [--cwd <dir>]
mcpbunker init [--force] [--cwd <dir>]
mcpbunker presets
mcpbunker --version | -v
mcpbunker --help | -h
```

---

## Configuration Schema

Use `schema.json` in `mcpbunker.config.json` for editor validation and autocompletion. MCPBunker checks the file against the same rules when it starts: a misspelled setting or a value of the wrong type stops it with a message that names the place, so a rule is never ignored in silence.

```json
{
  "$schema": "https://raw.githubusercontent.com/seifeddineamireche/mcpbunker/main/schema.json",
  "presets": ["filesystem"],
  "servers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.7.1", "./src"]
    }
  },
  "policy": {
    "readOnly": false,
    "allowedPaths": ["./src"],
    "blockDestructiveSql": true,
    "blockDangerousShell": true,
    "blockPrivateIps": true,
    "pinToolHashes": true,
    "blockPromptInjectionInDescriptions": true,
    "maxCallsPerMinute": 120
  },
  "vault": {
    "enabled": true,
    "secrets": [
      {
        "name": "API_TOKEN",
        "envVar": "MY_API_TOKEN",
        "allowedServers": ["api"]
      }
    ],
    "scrubResponses": true,
    "blockCanaryExfiltration": true
  },
  "lazy": {
    "enabled": true,
    "thresholdTools": 6,
    "maxDescriptionChars": 180
  },
  "dashboard": {
    "enabled": false,
    "host": "127.0.0.1",
    "port": 4318
  },
  "hashPinFile": ".mcpbunker/tool-pins.json",
  "toolCallTimeoutMs": 300000
}
```

A tool call may take 5 minutes (`toolCallTimeoutMs`); other requests to an upstream server may take 30 seconds (`requestTimeoutMs`). When a call runs out of time, or when the client cancels it, the upstream server is told to stop.

---

## Documentation & Governance

- [Enterprise & Team Architecture Guide](https://github.com/seifeddineamireche/mcpbunker/blob/main/docs/enterprise-architecture.md)
- [Contributing Guide (Add a Security Preset in 5 Minutes)](https://github.com/seifeddineamireche/mcpbunker/blob/main/CONTRIBUTING.md)
- [Security Policy](https://github.com/seifeddineamireche/mcpbunker/blob/main/SECURITY.md)
- [Code of Conduct](https://github.com/seifeddineamireche/mcpbunker/blob/main/CODE_OF_CONDUCT.md)
- [JSON Schema (`schema.json`)](https://github.com/seifeddineamireche/mcpbunker/blob/main/schema.json)

## License

Licensed under the [Apache License 2.0](https://github.com/seifeddineamireche/mcpbunker/blob/main/LICENSE).
