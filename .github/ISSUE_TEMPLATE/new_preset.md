---
name: New Security Preset
about: Propose or contribute a built-in security preset for an MCP server
title: "[Preset]: "
labels: preset, enhancement
assignees: ""
---

## Target MCP Server
- **Server / Ecosystem name**: (e.g. `slack`, `jira`, `kubernetes`, `linear`, `notion`, `supabase`)
- **Package / Repo URL**:
- **Typical tool names exposed**:

## Risk Profile
What dangerous actions or argument patterns should this preset block by default?
- Destructive tool names (glob patterns, e.g. `*delete*`, `*drop*`, `*transfer*`):
- Risky argument regex rules (`toolPattern`, `argPath`, `denyPattern`, `reason`):
- Path / host restrictions (`deniedPaths`, `allowedHosts`, `blockPrivateIps`):
- Recommended `readOnly` / `blockDestructiveSql` / `blockDangerousShell` settings:

## Sample Safe vs Blocked Tool Calls
**Should be ALLOWED:**
```json
{ "tool": "example_read", "arguments": { "id": "123" } }
```

**Should be BLOCKED:**
```json
{ "tool": "example_delete", "arguments": { "force": true } }
```

## Contribution Checklist
- [ ] I am willing to open a PR adding this preset and unit tests (see `CONTRIBUTING.md`)
