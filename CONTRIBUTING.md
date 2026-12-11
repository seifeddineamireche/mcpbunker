# Contributing to MCPBunker

Thank you for helping make local Model Context Protocol (MCP) tooling safer, faster, and leaner for everyone!

MCPBunker follows three strict engineering principles:
1. **Zero runtime dependencies:** `package.json` `dependencies` MUST remain `{}` (Node.js built-ins only).
2. **Protocol purity:** In `proxy` mode, `stdout` MUST carry strictly valid JSON-RPC 2.0 NDJSON frames—never write banners, debug logs, or errors to `stdout` (always use `stderr`).
3. **Defense-in-depth by default:** Strict TypeScript (`strict: true`, `noUncheckedIndexedAccess: true`), no `shell: true` spawns, loopback-only dashboard binding with Host-header validation, and zero `innerHTML` in UI code.

---

## Development Setup

Requirements: **Node.js >= 20** and **npm**.

```bash
git clone https://github.com/seifeddineamireche/mcpbunker.git
cd mcpbunker
npm ci
npm run typecheck
npm test
```

Helpful npm scripts:
- `npm run build` — compiles `src/` to `dist/` and sets executable permissions on `dist/cli.js`
- `npm run typecheck` — typechecks both `src/` and `tests/`
- `npm test` — builds, compiles tests, and runs Node's built-in `node --test` runner across all test suites

---

## Add a New Security Preset in 5 Minutes

Contributing a security preset for an MCP server you use (e.g. Kubernetes, Linear, Notion, Jira, Slack, Redis, Terraform, AWS, Supabase) is the fastest high-impact way to contribute to MCPBunker!

### Step 1: Add the preset definition in `src/security/presets.ts`

Open `src/security/presets.ts` and add a new entry to `BUILTIN_PRESETS`:

```ts
kubernetes: {
  name: 'kubernetes',
  description:
    'Blocks destructive Kubernetes cluster operations (namespace/pod/deployment deletions, exec into pods, RBAC escalation, and secret dumps).',
  policy: {
    denyTools: [
      '*delete_namespace*',
      '*delete_deployment*',
      '*delete_pod*',
      '*exec_pod*',
      '*apply_rbac*',
      '*get_secret*',
    ],
    argDenyRules: [
      {
        toolPattern: '*delete*',
        argPath: '*namespace*',
        denyPattern: '^(?:kube-system|kube-public|kube-node-lease)$',
        reason: 'Kubernetes preset blocked deletions targeting system namespaces',
      },
      {
        toolPattern: '*apply*',
        argPath: '*namespace*',
        denyPattern: '^(?:kube-system|kube-public|kube-node-lease)$',
        reason: 'Kubernetes preset blocked apply mutations targeting system namespaces',
      },
      {
        toolPattern: '*patch*',
        argPath: '*namespace*',
        denyPattern: '^(?:kube-system|kube-public|kube-node-lease)$',
        reason: 'Kubernetes preset blocked patch mutations targeting system namespaces',
      },
    ],
  },
},
```

Guidelines for great presets:
- **Prefer low false positives:** Allow read/list/search operations by default and target genuinely destructive or high-blast-radius operations (`denyTools`, `argDenyRules`, `deniedPaths`, `blockDestructiveSql`, `blockDangerousShell`, `blockPrivateIps`).
- **Write clear, actionable `reason` strings:** The LLM reads the `reason` when a tool call is blocked—clear reasons help the agent recover safely without looping.
- **Avoid catastrophic regex backtracking:** Keep `denyPattern` expressions linear-time and bounded (avoid nested quantifiers like `(a+)+`).

### Step 2: Add unit tests

Add tests verifying:
1. `applyPresets` merges your new preset cleanly without mutating defaults.
2. Safe read/normal tool calls are **allowed**.
3. Dangerous tool names and malicious argument payloads are **blocked** with the expected `ruleId` / `reason`.

### Step 3: Update schema, document the preset & open a PR

1. Add the new preset name to the `presets` `enum` lists in `schema.json`.
2. Add a one-row entry to the **Built-in Security Presets** table in `README.md`.
3. Run `npm run typecheck && npm test` and verify everything passes cleanly.
4. Open a pull request using the PR template!

---

## Reporting Security Issues

Please do **not** report security vulnerabilities (policy bypasses, vault leaks, dashboard XSS/DNS-rebinding bugs) in public issues or pull requests. Follow the private disclosure process in [SECURITY.md](./SECURITY.md).

## Code of Conduct

All contributors and maintainers are expected to abide by our [Code of Conduct](./CODE_OF_CONDUCT.md) (Contributor Covenant v2.1).
