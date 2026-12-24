import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { BUNKER_NPX_SPEC, wrapConfigFile, unwrapConfigFile } from '../src/commands/wrap.js';
import { VERSION } from '../src/version.js';
import { DashboardServer } from '../src/dashboard/server.js';
import type { BunkerRuntimeStats } from '../src/types.js';

function rawHttpGet(port: number, path: string, hostHeader?: string): Promise<{ status: number; headers: Record<string, unknown>; body: string }> {
  return new Promise((resolvePromise, reject) => {
    const req = httpRequest(
      {
        hostname: '127.0.0.1',
        port,
        path,
        method: 'GET',
        headers: hostHeader ? { Host: hostHeader } : undefined,
      },
      (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          body += chunk;
        });
        res.on('end', () => {
          resolvePromise({
            status: res.statusCode ?? 0,
            headers: res.headers as Record<string, unknown>,
            body,
          });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

describe('wrap/unwrap, DashboardServer, and CLI', () => {
  it('wraps and unwraps VS Code servers (preserving inputs/envFile/type) and skips remote url servers', () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcpbunker-wrap-'));
    try {
      const vscodePath = join(dir, 'mcp.json');
      const original = {
        inputs: [{ type: 'promptString', id: 'pgPass', password: true }],
        servers: {
          localPg: {
            type: 'stdio',
            command: 'npx',
            args: ['-y', '@modelcontextprotocol/server-postgres@0.6.2'],
            envFile: '${workspaceFolder}/.env',
            env: { PGPASSWORD: '${input:pgPass}' },
          },
          remoteApi: {
            url: 'https://mcp.example.com/sse',
          },
        },
      };
      writeFileSync(vscodePath, JSON.stringify(original, null, 2), 'utf8');

      const wrapRes = wrapConfigFile(vscodePath, {
        presets: ['postgres'],
        readOnly: true,
      });
      assert.deepEqual(wrapRes.wrapped, ['localPg']);
      assert.deepEqual(wrapRes.skippedRemote, ['remoteApi']);
      assert.equal(wrapRes.changed, true);
      assert.ok(wrapRes.backupPath && existsSync(wrapRes.backupPath));

      const afterWrap = JSON.parse(readFileSync(vscodePath, 'utf8')) as {
        inputs: unknown[];
        servers: {
          localPg: { type: string; command: string; args: string[]; envFile: string; env: Record<string, string> };
          remoteApi: { url: string };
        };
      };
      assert.equal(afterWrap.inputs.length, 1);
      assert.equal(afterWrap.servers.localPg.type, 'stdio');
      assert.equal(afterWrap.servers.localPg.envFile, '${workspaceFolder}/.env');
      assert.equal(afterWrap.servers.localPg.env['PGPASSWORD'], '${input:pgPass}');
      assert.equal(afterWrap.servers.localPg.command, 'npx');
      assert.deepEqual(afterWrap.servers.localPg.args.slice(0, 3), ['-y', BUNKER_NPX_SPEC, 'proxy']);
      assert.ok(afterWrap.servers.localPg.args.includes('--preset'));
      assert.ok(afterWrap.servers.localPg.args.includes('--readonly'));
      assert.equal(afterWrap.servers.remoteApi.url, 'https://mcp.example.com/sse');

      // Second wrap must be idempotent
      const wrapAgain = wrapConfigFile(vscodePath);
      assert.equal(wrapAgain.changed, false);
      assert.deepEqual(wrapAgain.skippedAlreadyWrapped, ['localPg']);

      // Unwrap restores original command & args cleanly
      const unwrapRes = unwrapConfigFile(vscodePath);
      assert.deepEqual(unwrapRes.unwrapped, ['localPg']);
      const afterUnwrap = JSON.parse(readFileSync(vscodePath, 'utf8')) as typeof original;
      assert.equal(afterUnwrap.servers.localPg.command, 'npx');
      assert.deepEqual(afterUnwrap.servers.localPg.args, ['-y', '@modelcontextprotocol/server-postgres@0.6.2']);
      assert.equal(afterUnwrap.servers.localPg.envFile, '${workspaceFolder}/.env');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('unwraps an entry that was wrapped with the release file of 0.1.0', () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcpbunker-unwrap-'));
    try {
      const path = join(dir, '.mcp.json');
      const args = ['-y', '--allow-remote=root', 'https://github.com/seifeddineamireche/mcpbunker/releases/download/v0.1.0/mcpbunker-0.1.0.tgz', 'proxy', '--name=db', '--readonly', '--', 'node', './server.js'];
      writeFileSync(path, JSON.stringify({ mcpServers: { db: { command: 'npx', args } } }), 'utf8');
      assert.deepEqual(unwrapConfigFile(path).unwrapped, ['db']);
      const after = JSON.parse(readFileSync(path, 'utf8')) as { mcpServers: { db: { command: string; args: string[] } } };
      assert.deepEqual(after.mcpServers.db, { command: 'node', args: ['./server.js'] });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('pins this version in wrapped configs, and the README installs from npm', () => {
    assert.equal(BUNKER_NPX_SPEC, `mcpbunker@${VERSION}`);
    const readme = readFileSync(resolve(process.cwd(), 'README.md'), 'utf8');
    assert.ok(readme.includes('npm install -g mcpbunker\n'));
    assert.doesNotMatch(readme, /allow-remote|not on the npm registry/);
  });

  it('serves local dashboard with security headers and blocks DNS rebinding Host headers', async () => {
    const stats: BunkerRuntimeStats = {
      startedAt: new Date().toISOString(),
      version: '0.1.0',
      servers: [{ name: 'mock', connected: true, toolCount: 20 }],
      totalCalls: 12,
      allowedCalls: 10,
      blockedCalls: 2,
      canaryTrips: 1,
      redactedResponses: 1,
      rugPullAlerts: 0,
      tokenSavings: {
        upstreamToolCount: 20,
        exposedToolCount: 3,
        rawSchemaTokens: 9000,
        exposedSchemaTokens: 600,
        savedTokens: 8400,
        savedPercent: 93,
        lazyActive: true,
      },
    };

    const server = new DashboardServer({
      host: '127.0.0.1',
      port: 0,
      getStats: () => stats,
      getEvents: () => [],
    });

    const { port } = await server.start();
    try {
      const health = await rawHttpGet(port, '/health');
      assert.equal(health.status, 200);
      assert.equal(health.headers['x-content-type-options'], 'nosniff');
      assert.equal(health.headers['x-frame-options'], 'DENY');

      const apiStats = await rawHttpGet(port, '/api/stats');
      assert.equal(apiStats.status, 200);
      assert.equal((JSON.parse(apiStats.body) as BunkerRuntimeStats).tokenSavings.savedPercent, 93);

      const page = await rawHttpGet(port, '/');
      assert.equal(page.status, 200);
      assert.ok(page.body.includes('MCPBunker'));
      assert.ok(!page.body.includes('innerHTML'));

      // DNS rebinding attempt MUST be blocked with HTTP 403
      const rebind = await rawHttpGet(port, '/api/stats', `evil.attacker.com:${port}`);
      assert.equal(rebind.status, 403);
    } finally {
      await server.stop();
    }
  });

  it('runs built CLI commands cleanly (--version, presets, init)', () => {
    const cliPath = resolve(process.cwd(), 'dist', 'cli.js');
    const ver = execFileSync(process.execPath, [cliPath, '--version'], { encoding: 'utf8' }).trim();
    assert.equal(ver, VERSION);

    const presetsOut = execFileSync(process.execPath, [cliPath, 'presets'], { encoding: 'utf8' });
    assert.ok(presetsOut.includes('postgres'));
    assert.ok(presetsOut.includes('stripe'));

    const dir = mkdtempSync(join(tmpdir(), 'mcpbunker-init-'));
    try {
      execFileSync(process.execPath, [cliPath, 'init', '--cwd', dir], { encoding: 'utf8' });
      assert.equal(existsSync(join(dir, 'mcpbunker.config.json')), true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
