# Security Policy

MCPBunker is a local security boundary for Model Context Protocol (MCP) tool traffic. We take vulnerability reports seriously and appreciate coordinated disclosure from the security research community.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please report security issues privately via **GitHub Security Advisories**:

- Use the **Report a vulnerability** button under the repository's **Security** tab, or submit a private advisory directly at [https://github.com/seifeddineamireche/mcpbunker/security/advisories/new](https://github.com/seifeddineamireche/mcpbunker/security/advisories/new).

Please include:
- Affected component (policy engine, canary vault, lazy router, dashboard server, config wrapper, or CLI)
- Exact reproduction steps or proof-of-concept payload (e.g. a bypass for SQL/shell/SSRF/path-traversal inspection, rug-pull pin bypass, canary exfiltration leak, or dashboard XSS/DNS-rebinding issue)
- Node.js version, OS, and MCPBunker configuration used
- Potential impact and any suggested remediation

## Disclosure & Response Timeline

- **Acknowledgment:** Within 48 hours of receipt.
- **Initial triage & severity assessment:** Within 5 business days.
- **Remediation & coordinated release:** Target within 14 days for high/critical bypasses, with credit given to the reporter in release notes (unless anonymity is requested).

## Security Architecture & Scope

### In Scope
- **Policy firewall bypasses:** Evasion of destructive SQL detection, dangerous shell detection, path traversal / sensitive path blocks, SSRF / private IP / cloud metadata blocks, read-only enforcement, tool allow/deny glob matching, or custom `argDenyRules`.
- **Rug-pull & prompt-injection bypasses:** Bypassing SHA-256 tool schema pinning or tool-description prompt-injection screening.
- **Canary Secret Vault leaks:** Real secret values leaking back to the LLM in tool responses, error messages, audit logs, or being substituted into unauthorized upstream servers.
- **Dashboard server vulnerabilities:** DNS rebinding (`Host` header bypass), binding outside loopback, XSS in rendered trace events, or CSP bypasses.
- **Config wrapper safety:** Corrupting unrelated client settings or unsafe path handling in `mcpbunker wrap` / `unwrap`.

### Out of Scope
- Compromised local host OS / root attacker with direct read access to the host environment variables where real secrets live.
- Vulnerabilities inside third-party upstream MCP servers themselves (please report those to the respective upstream maintainers, though we welcome new MCPBunker preset rules to mitigate known upstream risks).
- Denial of service requiring local process execution privileges on the user's machine.
