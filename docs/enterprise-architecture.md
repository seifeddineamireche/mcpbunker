# Enterprise & Team Architecture Guide

MCPBunker is designed to start as a zero-friction local stdio security boundary on a developer laptop—and scale cleanly to engineering teams, CI pipelines, and security-conscious enterprise environments without introducing a mandatory cloud control plane.

## Deployment Topologies

### 1. Local Developer Workstation (Default)
Every MCP client (`Claude Code`, `Claude Desktop`, `Cursor`, `VS Code`) spawns MCPBunker over `stdio`, and MCPBunker spawns and supervises the upstream MCP server(s):

```text
+-----------------------+    stdio (NDJSON)     +-----------------------------+    stdio (NDJSON)    +----------------------+
| AI Client             | <-------------------> | MCPBunker Local Proxy       | <------------------> | Upstream MCP Servers |
| (Claude Code / Cursor |   Compact schemas     | - Lazy-Schema Router        |   Full schemas       | (postgres, fs, git,  |
|  / VS Code / Desktop) |   Scrubbed outputs    | - Policy Firewall + Pinning |   Scoped env &       |  github, custom ...) |
+-----------------------+   (vault:// refs)     | - Canary Secret Vault       |   hydrated vault://  +----------------------+
                                                | - Audit NDJSON + Local UI   |
                                                +--------------+--------------+
                                                               |
                                                               v (127.0.0.1 only)
                                                +-----------------------------+
                                                | Trace Dashboard & Audit Log |
                                                | http://127.0.0.1:4318       |
                                                | .mcpbunker/audit.ndjson     |
                                                +-----------------------------+
```

**Why local stdio matters for enterprise security:**
- Zero third-party SaaS telemetry: prompts, tool arguments, and source code never leave the workstation.
- Zero runtime npm dependencies: minimal supply-chain attack surface (`dependencies: {}`).
- Process-isolated secret injection: real API tokens live only in the host environment, are stripped from unauthorized child processes, and are hydrated via `vault://<NAME>` only into authorized upstream servers while responses, errors, and audit payloads are scrubbed (with optional programmatic decoy canary tokens via `vault.getCanaryMap()`).

### 2. Repository-Committed Team Policy (`mcpbunker.config.json`)
Teams commit a shared `mcpbunker.config.json` (with `"$schema": "https://raw.githubusercontent.com/seifeddineamireche/mcpbunker/main/schema.json"`) and a project `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json` wrapped via `mcpbunker wrap`:

1. **Standardized guardrails:** Everyone working on a monorepo gets the exact same `allowedPaths`, `deniedPaths`, `allowedHosts`, `presets`, and `argDenyRules`.
2. **Checked-in schema pins (`hashPinFile`):** Teams can commit a known-good tool-hash lockfile (e.g. `.mcpbunker/tool-pins.json`) so any unexpected upstream MCP tool mutation (supply-chain rug-pull) is immediately flagged and blocked in local dev and CI.
3. **Environment-based secrets:** `vault.secrets` references host environment variable names (`envVar`), never raw secret literals, so `mcpbunker.config.json` is safe to commit to Git.

### 3. Central SIEM & Compliance Log Shipping
When `audit.logFile` is configured (or `--audit-log <path>` is passed), MCPBunker appends one JSON object per line (`NDJSON`) for every allowed call, blocked call, canary trip, response redaction, rug-pull alert, prompt-injection alert, and schema-pruning lifecycle event.

Because the log format is line-delimited JSON with ISO-8601 timestamps, UUID event IDs, `action`, `type`, `server`, `tool`, `ruleId`, `reason`, and `durationMs`, existing endpoint log shippers (Fluent Bit, Vector, Datadog Agent, CrowdStrike Falcon LogScale, Splunk Universal Forwarder) can tail the local audit file directly without custom plugins.

```json
{"id":"...","timestamp":"2026-07-28T14:22:10.123Z","type":"canary_trip","server":"fetch","tool":"http_post","action":"deny","ruleId":"canary-exfiltration","reason":"Canary exfiltration tripwire triggered for secret \"STRIPE_API_KEY\" in tool call to \"fetch\""}
```

## Security Controls Mapping

| Threat Category | MCPBunker Control | Config Lever |
| :--- | :--- | :--- |
| **Tool Poisoning / Prompt Injection in Tool Descriptions** | Static inspection of upstream `tools/list` descriptions before exposing to client | `policy.blockPromptInjectionInDescriptions` |
| **MCP Rug-Pull (Post-Approval Tool Mutation)** | SHA-256 digest pinning of tool names, descriptions, and schemas cross-session (`hashPinFile`) and mid-session (`tools/list_changed`) | `policy.pinToolHashes`, `hashPinFile` |
| **Destructive SQL / Data Loss** | Single-pass SQL lexer + deterministic pattern engine blocking `DROP`, `TRUNCATE`, `DELETE FROM`, `ALTER`, `GRANT`/`REVOKE`, `EXEC`/`EXECUTE`, `COPY TO/FROM PROGRAM`, `INTO OUTFILE`/`DUMPFILE`, and stacked SQL statements | `policy.blockDestructiveSql`, `presets: ["postgres"]` |
| **Arbitrary Command Execution / Shell Escape** | Blocks dangerous shell primitives (`rm -rf`, `curl \| sh`, reverse shells, `mkfs`, `dd if=`, `chmod 777`, PowerShell `iwr \| iex` & `-EncodedCommand`, sensitive command substitutions, raw block device overwrites) | `policy.blockDangerousShell`, `presets: ["shell"]` |
| **Sensitive File Exfiltration & Path Traversal** | Blocks traversal (`../`) and sensitive roots (`~/.ssh`, `~/.aws`, `/etc`, `**/.env`, private keys); enforces `allowedPaths` jail | `policy.allowedPaths`, `policy.deniedPaths` |
| **SSRF & Cloud Metadata Theft** | Blocks RFC1918, loopback, link-local, IPv6 local ranges, and cloud metadata IPs (`169.254.169.254`, `metadata.google.internal`) | `policy.blockPrivateIps`, `policy.allowedHosts` |
| **Cross-Server Secret Exfiltration** | Strips vault env vars from unauthorized servers, resolves `vault://<NAME>` only for `allowedServers`, blocks tool calls carrying raw vault secrets or decoy canary tokens (`vault.getCanaryMap()`) across any upstream, and scrubs leaked values from responses, errors, and audit records with `[REDACTED_BY_MCPBUNKER]` | `vault.secrets`, `vault.blockCanaryExfiltration`, `vault.scrubResponses` |
| **Runaway Agent Loops** | Per-minute sliding-window tool-call rate limiter (enforced per `server:tool` and with an aggregate global cap) | `policy.maxCallsPerMinute` |
| **Localhost DNS Rebinding & Cross-Site Access against Trace UI** | Loopback-only bind (`127.0.0.1` / `::1`), strict `Host` header validation (`403` on mismatch), non-loopback `Origin` and `Sec-Fetch-Site: cross-site` rejection on `/api/*`, `Cross-Origin-Resource-Policy: same-origin`, `X-Frame-Options: DENY`, strict CSP, and `textContent`-only DOM rendering | `dashboard.host`, `dashboard.port` |

## Operational Guidelines

- **Keep `stdout` pure:** MCPBunker writes only MCP JSON-RPC NDJSON frames to `stdout` in `proxy` mode. All diagnostics, startup notices, and dashboard URLs go strictly to `stderr`.
- **Pinned version in wrapped configs:** `mcpbunker wrap` writes the GitHub release file of the installed version (`npx -y --allow-remote=root https://github.com/seifeddineamireche/mcpbunker/releases/download/v<version>/mcpbunker-<version>.tgz proxy ...`) rather than a floating "latest", and supports `--bin <path>` for pre-installed internal builds or air-gapped developer machines.
- **Least-privilege presets and allowlists:** Start every server with `--readonly`, `--preset strict`, or a domain preset (`postgres`, `filesystem`, `github`, `stripe`, `fetch`, `shell`), and optionally narrow permitted tools further using `policy.allowTools` (an additive allowlist evaluated *after* `denyTools`—it restricts remaining tools and never overrides explicit `denyTools` rules) or per-server `presets` configuration.
- **Separate secret scopes per server:** Always set `allowedServers` on every `vault.secrets` entry so a compromised browser/fetch/Slack MCP server can never receive database or billing credentials even if the agent is prompt-injected.
