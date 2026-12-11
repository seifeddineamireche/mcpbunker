## Summary
Describe what this PR changes and why.

Closes #(issue)

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] New built-in security preset
- [ ] Security hardening
- [ ] Documentation / DX

## Security & Protocol Checklist
- [ ] Zero new runtime dependencies added (`package.json` `dependencies` remains `{}`)
- [ ] In `proxy` mode, `stdout` remains strictly pure JSON-RPC NDJSON (all logs go to `stderr`)
- [ ] No `innerHTML` or unescaped HTML introduced in dashboard UI
- [ ] Loopback / DNS-rebinding protections preserved
- [ ] Strict TypeScript (`noUncheckedIndexedAccess: true`) passes cleanly

## Verification
- [ ] `npm run typecheck` passes
- [ ] `npm test` passes
- [ ] Added/updated unit or integration tests covering the change
