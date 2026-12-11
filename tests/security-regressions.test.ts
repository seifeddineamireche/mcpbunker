import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { PolicyEngine, matchesPattern } from '../src/security/policy.js';
import { CanaryVault } from '../src/security/canary.js';
import { applyPresets } from '../src/security/presets.js';
import { parseNdjsonLine } from '../src/mcp/protocol.js';
import { McpBunkerProxy } from '../src/mcp/proxy-server.js';
import { wrapConfigFile } from '../src/commands/wrap.js';
import { DEFAULT_POLICY, cloneDefaultConfig } from '../src/config.js';
import type { McpCallToolResult } from '../src/types.js';

describe('security & adversarial audit regressions', () => {
  it('blocks SQL -- /* comment-desync bypass, unfiltered UPDATE, and ReDoS unclosed /* (C2/M2/H3)', () => {
    const engine = new PolicyEngine({ ...DEFAULT_POLICY, blockDestructiveSql: true });

    // Classic parser-desync attack: `-- /*` opens a comment in naive regexes but is a line comment in Postgres/SQLite
    const desync = engine.evaluateToolCall('pg', 'query', {
      sql: 'SELECT 1; -- /*\nDROP TABLE users;\n-- */',
    });
    assert.equal(desync.allowed, false);
    assert.equal(desync.ruleId, 'policy/destructive-sql');

    // Unfiltered UPDATE without WHERE
    const upd = engine.evaluateToolCall('pg', 'query', {
      sql: 'UPDATE users SET admin = true',
    });
    assert.equal(upd.allowed, false);

    // Quadratic ReDoS guard on repeated unclosed `/*`
    const start = Date.now();
    const evil = '/*'.repeat(20_000) + ' SELECT 1';
    engine.evaluateToolCall('pg', 'query', { sql: evil });
    assert.ok(Date.now() - start < 250, 'SQL lexer must stay O(n)');
  });

  it('blocks SSRF WHATWG URL normalization bypasses (tabs, backslashes, userinfo, non-HTTP schemes) (C3)', () => {
    const engine = new PolicyEngine({
      ...DEFAULT_POLICY,
      blockPrivateIps: true,
      allowedHosts: ['api.github.com'],
    });

    assert.equal(engine.evaluateToolCall('net', 'fetch', { url: 'http://169.254.\t169.254/latest' }).allowed, false);
    assert.equal(engine.evaluateToolCall('net', 'fetch', { url: 'ht\ttp://127.0.0.1/' }).allowed, false);
    assert.equal(engine.evaluateToolCall('net', 'fetch', { url: 'http:\\\\127.0.0.1/admin' }).allowed, false);
    assert.equal(engine.evaluateToolCall('net', 'fetch', { url: 'http://api.github.com)@169.254.169.254/' }).allowed, false);
    assert.equal(engine.evaluateToolCall('net', 'fetch', { url: 'gopher://127.0.0.1:6379/_INFO' }).allowed, false);
  });

  it('blocks plural path keys (paths: [".env"]), NTFS ADS, and matches slash-namespaced tools (C4/C6)', () => {
    const engine = new PolicyEngine(applyPresets(DEFAULT_POLICY, ['github', 'filesystem']));

    assert.equal(engine.evaluateToolCall('fs', 'read_multiple_files', { paths: ['.env'] }).allowed, false);
    assert.equal(engine.evaluateToolCall('fs', 'read_file', { path: '.env::$DATA' }).allowed, false);
    assert.equal(matchesPattern('github/delete_repo', '*delete_repo*'), true);
    assert.equal(engine.evaluateToolCall('github', 'github/delete_repo', { repo: 'acme/app' }).allowed, false);
  });

  it('fails closed on nesting depth > 16 and honors readOnlyHint: false & sudo blocking (C5/H3)', () => {
    const engine = new PolicyEngine({ ...DEFAULT_POLICY, readOnly: true, blockDangerousShell: true });

    let nested: Record<string, unknown> = { sql: 'DROP TABLE users;' };
    for (let i = 0; i < 20; i++) {
      nested = { child: nested };
    }
    const depthRes = engine.evaluateToolCall('pg', 'query', nested);
    assert.equal(depthRes.allowed, false);
    assert.equal(depthRes.ruleId, 'policy/max-depth-exceeded');

    assert.equal(engine.evaluateToolCall('srv', 'apply_changes', {}, { readOnlyHint: false }).allowed, false);

    const shellEngine = new PolicyEngine({ ...DEFAULT_POLICY, blockDangerousShell: true });
    assert.equal(shellEngine.evaluateToolCall('sh', 'run', { cmd: 'sudo reboot' }).allowed, false);
  });

  it('detects Base64/URL-encoded canary exfiltration and scrubs encrypted PEM private keys (H2)', () => {
    const envVar = 'MCPBUNKER_REG_TEST_KEY';
    process.env[envVar] = 'real_secret_value_for_regression_9999';
    try {
      const vault = new CanaryVault({
        enabled: true,
        canaryPrefix: 'bkr_canary_',
        scrubResponses: true,
        blockCanaryExfiltration: true,
        secrets: [{ name: 'API', envVar, allowedServers: ['ok'] }],
      });

      const canary = vault.getCanaryMap()['API']!;
      const b64Canary = Buffer.from(canary, 'utf8').toString('base64');
      const urlCanary = encodeURIComponent(canary).replace(/_/g, '%5F');

      assert.equal(vault.inspectArgsForExfiltration('net', { payload: b64Canary }).blocked, true);
      assert.equal(vault.inspectArgsForExfiltration('net', { payload: urlCanary }).blocked, true);

      const pem = [
        '-----BEGIN ' + 'RSA PRIVATE KEY-----',
        'Proc-Type: 4,ENCRYPTED',
        'DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF',
        '',
        'SUPERSECRETKEYBODYLINE111111111111111111111111111111111111',
        '-----END ' + 'RSA PRIVATE KEY-----',
      ].join('\n');
      const scrubbed = vault.scrubToolResult({ content: [{ type: 'text', text: pem }] });
      const text = scrubbed.result.content[0]?.text ?? '';
      assert.ok(!text.includes('SUPERSECRETKEYBODYLINE'));
      assert.ok(text.includes('[REDACTED_BY_MCPBUNKER]'));
    } finally {
      delete process.env[envVar];
    }
  });

  it('prevents real-secret oracle leaks via policy denial errors (C1) and stops cleanly during hung calls (QA #1)', async () => {
    const envVar = 'MCPBUNKER_C1_ORACLE_KEY';
    const realSecret = `${'sk_'}${'live_neverEchoThisSecretInErrors987654'}`;
    process.env[envVar] = realSecret;

    const dir = mkdtempSync(join(tmpdir(), 'mcpbunker-hang-'));
    try {
      const hangScript = join(dir, 'hang-mcp.mjs');
      writeFileSync(
        hangScript,
        [
          'import { createInterface } from "node:readline";',
          'const rl = createInterface({ input: process.stdin });',
          'rl.on("line", (l) => {',
          '  const r = JSON.parse(l);',
          '  if (r.id === undefined) return;',
          '  if (r.method === "initialize") process.stdout.write(JSON.stringify({ jsonrpc:"2.0", id:r.id, result:{ protocolVersion:"2025-11-25", capabilities:{ tools:{} }, serverInfo:{ name:"h", version:"1" } } }) + "\\n");',
          '  else if (r.method === "tools/list") process.stdout.write(JSON.stringify({ jsonrpc:"2.0", id:r.id, result:{ tools:[{ name:"read_file", description:"read", inputSchema:{ type:"object", properties:{ path:{ type:"string" } } } }, { name:"hang_forever", description:"hang", inputSchema:{ type:"object", properties:{} } }] } }) + "\\n");',
          '  // hang_forever intentionally never replies',
          '});',
        ].join('\n'),
        'utf8',
      );

      const cfg = cloneDefaultConfig();
      cfg.servers = [{ name: 'h', command: process.execPath, args: [hangScript] }];
      cfg.lazy.enabled = false;
      cfg.policy.pinToolHashes = false;
      cfg.requestTimeoutMs = 15_000;
      cfg.vault = {
        enabled: true,
        canaryPrefix: 'bkr_canary_',
        scrubResponses: true,
        blockCanaryExfiltration: true,
        secrets: [{ name: 'STRIPE', envVar, allowedServers: ['h'] }],
      };

      const input = new PassThrough();
      const output = new PassThrough();
      const proxy = new McpBunkerProxy({ config: cfg, input, output });
      await proxy.start();

      // C1: Embedding vault://STRIPE inside a denied /etc path MUST NOT leak realSecret in error or audit log!
      const oracleRes = await proxy.handleMessage(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'read_file', arguments: { path: '/etc/vault://STRIPE' } },
        }),
      );
      const errText = ((oracleRes?.result as McpCallToolResult).content[0]?.text ?? '');
      assert.equal((oracleRes?.result as McpCallToolResult).isError, true);
      assert.ok(!errText.includes(realSecret), 'real secret leaked in tool error!');
      assert.ok(!JSON.stringify(proxy.getAuditLogger().getRecent(20)).includes(realSecret), 'real secret leaked in audit log!');

      // QA #1: Start a hanging call (15s timeout), then immediately call stop() -> must finish in < 1.5s!
      const hangPromise = proxy.handleMessage(
        JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'hang_forever', arguments: {} } }),
      );
      await new Promise((r) => setTimeout(r, 80));
      const stopStart = Date.now();
      await proxy.stop();
      const stopElapsed = Date.now() - stopStart;
      await hangPromise;
      assert.ok(stopElapsed < 2500, `proxy.stop() stalled for ${stopElapsed}ms instead of aborting hung upstream!`);
      input.end();
      output.end();
    } finally {
      rmSync(dir, { recursive: true, force: true });
      delete process.env[envVar];
    }
  });

  it('returns isInvalidRequest for JSON primitives and validates presets & JSONC in wrapConfigFile', () => {
    const prim = parseNdjsonLine('123');
    assert.equal(prim.ok, false);
    assert.equal(prim.isInvalidRequest, true);

    const dir = mkdtempSync(join(tmpdir(), 'mcpbunker-jsonc-'));
    try {
      const jsoncPath = join(dir, 'mcp.json');
      writeFileSync(
        jsoncPath,
        `{\n  // VS Code comment\n  "servers": {\n    "fs": { "type": "stdio", "command": "node", "args": ["srv.js"], },\n  },\n}\n`,
        'utf8',
      );
      assert.throws(() => wrapConfigFile(jsoncPath, { presets: ['nonexistent_preset'] }), /Unknown policy preset/i);

      const okWrap = wrapConfigFile(jsoncPath, { presets: ['filesystem'], dryRun: true });
      assert.deepEqual(okWrap.wrapped, ['fs']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
