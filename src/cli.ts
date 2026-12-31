#!/usr/bin/env node
import { existsSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  discoverClientConfigs,
  unwrapConfigFile,
  wrapConfigFile,
} from './commands/wrap.js';
import { cloneDefaultConfig, loadBunkerConfig } from './config.js';
import { DashboardServer } from './dashboard/server.js';
import { McpBunkerProxy } from './mcp/proxy-server.js';
import { BUILTIN_PRESETS, listPresets } from './security/presets.js';
import type { BunkerConfig, VaultSecretSpec } from './types.js';
import { VERSION } from './version.js';

const HELP_TEXT = `MCPBunker v${VERSION} — Local MCP firewall, lazy-schema pruner, canary secret vault & live trace UI

Usage:
  mcpbunker proxy [options] [-- <upstream-cmd> [upstream-args...]]
  mcpbunker wrap <config-file|--auto> [options]
  mcpbunker unwrap <config-file|--auto> [--dry-run] [--cwd <dir>]
  mcpbunker init [--force] [--cwd <dir>]
  mcpbunker presets
  mcpbunker --version | -v
  mcpbunker --help | -h

Proxy options:
  --config <file>                  Load multi-server configuration (default: auto-detect mcpbunker.config.json)
  --name <server>                  Logical server name for inline upstream command (default: "upstream")
  --preset <name>                  Apply built-in security preset (repeatable or comma-separated)
  --lazy                           Enable lazy-schema meta-router (default: enabled)
  --no-lazy                        Disable lazy-schema meta-router (expose all tools directly)
  --readonly                       Block mutating and destructive tool calls
  --allow-path <dir>               Restrict file path arguments to this directory (repeatable)
  --allow-host <host>              Restrict URL hostnames to this allowlist (repeatable)
  --secret <NAME=ENV[@srv1,srv2]>  Register Canary Vault secret from host env var (repeatable)
  --audit-log <file>               Append NDJSON audit events to file
  --hash-pins <file>               Persist SHA-256 tool schema pins across sessions
  --ui                             Start local loopback-only live trace dashboard
  --ui-port <port>                 Dashboard port (default: 4318; automatically enables --ui)
  --cwd <dir>                      Working directory for config and path resolution

Wrap options:
  --auto                           Discover and wrap all existing Claude Code, Claude Desktop, Cursor & VS Code configs
                                   (and those of Gemini CLI)
  --preset <name>                  Bake preset(s) into wrapped proxy args (repeatable or comma-separated)
  --readonly                       Add --readonly to wrapped proxy args
  --no-lazy                        Add --no-lazy to wrapped proxy args
  --bin <path>                     Custom mcpbunker binary path instead of npx
  --dry-run                        Preview wrapped config JSON without writing files
  --cwd <dir>                      Project directory for auto-discovery and ~/.claude.json matching

Examples:
  mcpbunker wrap .mcp.json --preset filesystem
  mcpbunker wrap --auto --readonly --dry-run
  mcpbunker proxy --name fs --preset filesystem --ui -- npx -y @modelcontextprotocol/server-filesystem@2025.7.1 ./src
  mcpbunker proxy --name app --preset postgres --secret DB_URL=DATABASE_URL@app -- node ./my-mcp-server.js
  mcpbunker init && mcpbunker proxy --config mcpbunker.config.json --ui
`;

interface ParsedFlagToken {
  flag: string;
  inlineValue?: string;
}

function splitFlagToken(token: string): ParsedFlagToken {
  const eqIdx = token.indexOf('=');
  if (eqIdx !== -1 && token.startsWith('--')) {
    return {
      flag: token.slice(0, eqIdx),
      inlineValue: token.slice(eqIdx + 1),
    };
  }
  return { flag: token };
}

function takeFlagValue(
  tokens: string[],
  index: number,
  parsed: ParsedFlagToken,
): { value: string; nextIndex: number } {
  if (parsed.inlineValue !== undefined) {
    return { value: parsed.inlineValue, nextIndex: index + 1 };
  }
  const next = tokens[index + 1];
  if (next === undefined) {
    throw new Error(`Missing value for option ${parsed.flag}`);
  }
  return { value: next, nextIndex: index + 2 };
}

function splitPresetList(raw: string): string[] {
  return raw
    .split(',')
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
}

function parseSecretFlag(raw: string): VaultSecretSpec {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new Error('Invalid --secret value: must not be empty (expected NAME=ENV_VAR)');
  }

  // Supports NAME=ENV_VAR, NAME=ENV_VAR@server1,server2, or bare NAME (uses same env var name)
  const atIdx = trimmed.indexOf('@');
  const mainPart = atIdx !== -1 ? trimmed.slice(0, atIdx) : trimmed;
  const serversPart = atIdx !== -1 ? trimmed.slice(atIdx + 1) : undefined;

  const eqIdx = mainPart.indexOf('=');
  let name: string;
  let envVar: string;
  if (eqIdx !== -1) {
    name = mainPart.slice(0, eqIdx).trim();
    envVar = mainPart.slice(eqIdx + 1).trim();
  } else {
    name = mainPart.trim();
    envVar = name;
  }

  if (!name || !envVar) {
    throw new Error(`Invalid --secret "${raw}": expected NAME=ENV_VAR[@srv1,srv2]`);
  }

  let allowedServers: string[] | undefined;
  if (atIdx !== -1) {
    const parsedServers = (serversPart ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    if (parsedServers.length === 0) {
      throw new Error(
        `Invalid --secret "${raw}": "@" must be followed by at least one server name (expected NAME=ENV_VAR@srv1,srv2)`,
      );
    }
    allowedServers = parsedServers;
  }

  return allowedServers ? { name, envVar, allowedServers } : { name, envVar };
}

function dedupeStrings(values: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const v of values) {
    if (!seen.has(v)) {
      seen.add(v);
      out.push(v);
    }
  }
  return out;
}

function handlePresetsCommand(args: string[]): void {
  for (const token of args) {
    if (token === '--help' || token === '-h') {
      console.log('Usage: mcpbunker presets');
      return;
    }
    throw new Error(`Unknown option or argument for presets: ${token}`);
  }
  const presets = listPresets();
  const maxNameLen = presets.reduce((max, p) => Math.max(max, p.name.length), 0);
  console.log(`Built-in MCPBunker security presets (${presets.length}):\n`);
  for (const preset of presets) {
    const padded = preset.name.padEnd(maxNameLen + 2, ' ');
    console.log(`  ${padded}${preset.description}`);
  }
  console.log('\nUse with: mcpbunker proxy --preset <name> ... or mcpbunker wrap <file> --preset <name>');
}

function handleInitCommand(args: string[]): void {
  let force = false;
  let cwd = process.cwd();

  let i = 0;
  while (i < args.length) {
    const token = args[i];
    if (!token) break;
    const parsed = splitFlagToken(token);
    if (parsed.flag === '--force' || parsed.flag === '-f') {
      force = true;
      i += 1;
    } else if (parsed.flag === '--cwd') {
      const taken = takeFlagValue(args, i, parsed);
      cwd = resolve(taken.value);
      i = taken.nextIndex;
    } else if (parsed.flag === '--help' || parsed.flag === '-h') {
      console.log('Usage: mcpbunker init [--force] [--cwd <dir>]');
      return;
    } else {
      throw new Error(`Unknown option for init: ${token}`);
    }
  }

  const targetPath = resolve(cwd, 'mcpbunker.config.json');
  if (existsSync(targetPath) && !force) {
    throw new Error(`Config file already exists at ${targetPath}. Pass --force to overwrite.`);
  }

  const scaffold = {
    $schema: 'https://raw.githubusercontent.com/seifeddineamireche/mcpbunker/main/schema.json',
    presets: ['filesystem'],
    servers: {
      filesystem: {
        command: 'npx',
        args: ['-y', '@modelcontextprotocol/server-filesystem@2025.7.1', './src'],
      },
    },
    policy: {
      readOnly: false,
      allowedPaths: ['./src'],
      deniedPaths: [
        '/etc',
        '/root',
        '~/.ssh',
        '~/.aws',
        '~/.gnupg',
        '~/.kube',
        '**/.ssh',
        '**/.aws',
        '**/.gnupg',
        '**/.kube',
        '**/.env',
        '**/.env.*',
        '**/id_rsa',
        '**/id_ed25519',
        '**/id_ecdsa',
        '**/id_dsa',
      ],
      blockDestructiveSql: true,
      blockDangerousShell: true,
      blockPrivateIps: true,
      pinToolHashes: true,
      blockPromptInjectionInDescriptions: true,
      maxCallsPerMinute: 120,
    },
    vault: {
      enabled: true,
      canaryPrefix: 'bkr_canary_',
      scrubResponses: true,
      blockCanaryExfiltration: true,
      secrets: [
        {
          name: 'EXAMPLE_API_KEY',
          envVar: 'EXAMPLE_API_KEY',
          allowedServers: ['filesystem'],
        },
      ],
    },
    lazy: {
      enabled: true,
      thresholdTools: 6,
      maxDescriptionChars: 180,
    },
    dashboard: {
      enabled: false,
      host: '127.0.0.1',
      port: 4318,
    },
    audit: {
      logFile: '.mcpbunker/audit.ndjson',
      maxMemoryEvents: 500,
    },
    hashPinFile: '.mcpbunker/tool-pins.json',
  };

  writeFileSync(targetPath, `${JSON.stringify(scaffold, null, 2)}\n`, 'utf8');
  console.log(`Created ${targetPath}`);
  console.log('Next: customize servers/secrets and run `mcpbunker proxy --config mcpbunker.config.json --ui`');
}

function handleWrapCommand(args: string[]): void {
  let auto = false;
  let targetFile: string | undefined;
  const presets: string[] = [];
  let readOnly = false;
  let noLazy = false;
  let dryRun = false;
  let bunkerBin: string | undefined;
  let cwd = process.cwd();

  let i = 0;
  while (i < args.length) {
    const token = args[i];
    if (!token) break;
    const parsed = splitFlagToken(token);
    if (parsed.flag === '--auto') {
      auto = true;
      i += 1;
    } else if (parsed.flag === '--preset') {
      const taken = takeFlagValue(args, i, parsed);
      presets.push(...splitPresetList(taken.value));
      i = taken.nextIndex;
    } else if (parsed.flag === '--readonly') {
      readOnly = true;
      i += 1;
    } else if (parsed.flag === '--no-lazy') {
      noLazy = true;
      i += 1;
    } else if (parsed.flag === '--dry-run') {
      dryRun = true;
      i += 1;
    } else if (parsed.flag === '--bin') {
      const taken = takeFlagValue(args, i, parsed);
      bunkerBin = taken.value;
      i = taken.nextIndex;
    } else if (parsed.flag === '--cwd') {
      const taken = takeFlagValue(args, i, parsed);
      cwd = resolve(taken.value);
      i = taken.nextIndex;
    } else if (parsed.flag === '--help' || parsed.flag === '-h') {
      console.log(
        'Usage: mcpbunker wrap <config-file|--auto> [--preset <name>] [--readonly] [--no-lazy] [--bin <path>] [--dry-run] [--cwd <dir>]',
      );
      return;
    } else if (token.startsWith('-')) {
      throw new Error(`Unknown option for wrap: ${token}`);
    } else if (!targetFile) {
      targetFile = token;
      i += 1;
    } else {
      throw new Error(`Unexpected argument for wrap: ${token}`);
    }
  }

  if (!auto && !targetFile) {
    throw new Error('Specify a config file path or --auto. Example: mcpbunker wrap .mcp.json');
  }

  const dedupedPresets = dedupeStrings(presets);
  for (const rawPreset of dedupedPresets) {
    const normalized = rawPreset.trim().toLowerCase();
    if (!Object.prototype.hasOwnProperty.call(BUILTIN_PRESETS, normalized)) {
      throw new Error(
        `Unknown policy preset "${rawPreset}". Available presets: ${Object.keys(BUILTIN_PRESETS).join(', ')}`,
      );
    }
  }

  const pathsToWrap: string[] = [];
  if (auto) {
    const discovered = discoverClientConfigs(cwd);
    const existing = discovered.filter((d) => d.exists);
    if (existing.length === 0) {
      console.log('No MCP client config files found. Checked:');
      for (const item of discovered) {
        console.log(`  - ${item.label}: ${item.path}`);
      }
      return;
    }
    for (const item of existing) {
      pathsToWrap.push(item.path);
    }
  } else if (targetFile) {
    pathsToWrap.push(resolve(process.cwd(), targetFile));
  }

  let errorCount = 0;
  for (const configPath of pathsToWrap) {
    try {
      const res = wrapConfigFile(configPath, {
        presets: dedupedPresets,
        readOnly,
        noLazy,
        bunkerBin,
        dryRun,
        cwd,
      });

      const modeLabel = res.dryRun ? '[dry-run] ' : '';
      console.log(`${modeLabel}${res.configPath}`);
      console.log(
        `  Wrapped: ${res.wrapped.length > 0 ? res.wrapped.join(', ') : '(none)'}`,
      );
      if (res.skippedAlreadyWrapped.length > 0) {
        console.log(`  Already wrapped: ${res.skippedAlreadyWrapped.join(', ')}`);
      }
      if (res.skippedRemote.length > 0) {
        console.log(`  Skipped remote (url-based): ${res.skippedRemote.join(', ')}`);
      }
      if (res.backupPath) {
        console.log(`  Backup: ${res.backupPath}`);
      }
      if (res.dryRun && res.changed) {
        console.log(res.outputJson);
      }
    } catch (err) {
      if (!auto) {
        throw err;
      }
      errorCount += 1;
      const message = err instanceof Error ? err.message : String(err);
      console.error(`[mcpbunker] Error wrapping ${configPath}: ${message}`);
    }
  }

  if (errorCount > 0) {
    process.exitCode = 1;
  }
}

function handleUnwrapCommand(args: string[]): void {
  let auto = false;
  let targetFile: string | undefined;
  let dryRun = false;
  let cwd = process.cwd();

  let i = 0;
  while (i < args.length) {
    const token = args[i];
    if (!token) break;
    const parsed = splitFlagToken(token);
    if (parsed.flag === '--auto') {
      auto = true;
      i += 1;
    } else if (parsed.flag === '--dry-run') {
      dryRun = true;
      i += 1;
    } else if (parsed.flag === '--cwd') {
      const taken = takeFlagValue(args, i, parsed);
      cwd = resolve(taken.value);
      i = taken.nextIndex;
    } else if (parsed.flag === '--help' || parsed.flag === '-h') {
      console.log('Usage: mcpbunker unwrap <config-file|--auto> [--dry-run] [--cwd <dir>]');
      return;
    } else if (token.startsWith('-')) {
      throw new Error(`Unknown option for unwrap: ${token}`);
    } else if (!targetFile) {
      targetFile = token;
      i += 1;
    } else {
      throw new Error(`Unexpected argument for unwrap: ${token}`);
    }
  }

  if (!auto && !targetFile) {
    throw new Error('Specify a config file path or --auto. Example: mcpbunker unwrap .mcp.json');
  }

  const pathsToUnwrap: string[] = [];
  if (auto) {
    const discovered = discoverClientConfigs(cwd);
    const existing = discovered.filter((d) => d.exists);
    if (existing.length === 0) {
      console.log('No MCP client config files found.');
      return;
    }
    for (const item of existing) {
      pathsToUnwrap.push(item.path);
    }
  } else if (targetFile) {
    pathsToUnwrap.push(resolve(process.cwd(), targetFile));
  }

  let errorCount = 0;
  for (const configPath of pathsToUnwrap) {
    try {
      const res = unwrapConfigFile(configPath, { dryRun, cwd });
      const modeLabel = res.dryRun ? '[dry-run] ' : '';
      console.log(`${modeLabel}${res.configPath}`);
      console.log(
        `  Unwrapped: ${res.unwrapped.length > 0 ? res.unwrapped.join(', ') : '(none)'}`,
      );
      if (res.skippedNotWrapped.length > 0) {
        console.log(`  Untouched: ${res.skippedNotWrapped.join(', ')}`);
      }
      if (res.dryRun && res.changed) {
        console.log(res.outputJson);
      }
    } catch (err) {
      if (!auto) {
        throw err;
      }
      errorCount += 1;
      const message = err instanceof Error ? err.message : String(err);
      console.error(`[mcpbunker] Error unwrapping ${configPath}: ${message}`);
    }
  }

  if (errorCount > 0) {
    process.exitCode = 1;
  }
}

function flushStdout(timeoutMs = 1500): Promise<void> {
  return new Promise<void>((resolveFlush) => {
    if (process.stdout.destroyed || !process.stdout.writable) {
      resolveFlush();
      return;
    }
    let settled = false;
    const finish = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      process.stdout.removeListener('error', finish);
      resolveFlush();
    };
    const timer = setTimeout(finish, timeoutMs);
    timer.unref();
    process.stdout.once('error', finish);
    try {
      process.stdout.write('', finish);
    } catch {
      finish();
    }
  });
}

async function handleProxyCommand(args: string[]): Promise<void> {
  // CRITICAL MCP RULE: stdout in proxy mode is strictly JSON-RPC NDJSON.
  // All diagnostics, banners, and errors MUST go exclusively to stderr (console.error).
  let configPath: string | undefined;
  let serverName = 'upstream';
  const presets: string[] = [];
  let lazyOverride: boolean | undefined;
  let readOnly = false;
  const allowPaths: string[] = [];
  const allowHosts: string[] = [];
  const secrets: VaultSecretSpec[] = [];
  let auditLogPath: string | undefined;
  let hashPinPath: string | undefined;
  let enableUi = false;
  let uiPort: number | undefined;
  let cwd = process.cwd();
  let upstreamTokens: string[] = [];
  let hasSeparator = false;

  // Scan flags statefully so values like `--name --` never prematurely trigger the `--` separator.
  let i = 0;
  while (i < args.length) {
    const token = args[i];
    if (token === undefined) break;
    if (token === '--') {
      hasSeparator = true;
      upstreamTokens = args.slice(i + 1);
      break;
    }
    const parsed = splitFlagToken(token);

    switch (parsed.flag) {
      case '--config': {
        const taken = takeFlagValue(args, i, parsed);
        configPath = taken.value;
        i = taken.nextIndex;
        break;
      }
      case '--name': {
        const taken = takeFlagValue(args, i, parsed);
        if (taken.value.trim().length === 0) {
          throw new Error('Invalid --name value: server name must not be empty');
        }
        serverName = taken.value;
        i = taken.nextIndex;
        break;
      }
      case '--preset': {
        const taken = takeFlagValue(args, i, parsed);
        presets.push(...splitPresetList(taken.value));
        i = taken.nextIndex;
        break;
      }
      case '--lazy':
        lazyOverride = true;
        i += 1;
        break;
      case '--no-lazy':
        lazyOverride = false;
        i += 1;
        break;
      case '--readonly':
        readOnly = true;
        i += 1;
        break;
      case '--allow-path': {
        const taken = takeFlagValue(args, i, parsed);
        allowPaths.push(taken.value);
        i = taken.nextIndex;
        break;
      }
      case '--allow-host': {
        const taken = takeFlagValue(args, i, parsed);
        allowHosts.push(taken.value);
        i = taken.nextIndex;
        break;
      }
      case '--secret': {
        const taken = takeFlagValue(args, i, parsed);
        secrets.push(parseSecretFlag(taken.value));
        i = taken.nextIndex;
        break;
      }
      case '--audit-log': {
        const taken = takeFlagValue(args, i, parsed);
        auditLogPath = taken.value;
        i = taken.nextIndex;
        break;
      }
      case '--hash-pins': {
        const taken = takeFlagValue(args, i, parsed);
        hashPinPath = taken.value;
        i = taken.nextIndex;
        break;
      }
      case '--ui':
        enableUi = true;
        i += 1;
        break;
      case '--ui-port': {
        const taken = takeFlagValue(args, i, parsed);
        if (!/^\d+$/.test(taken.value)) {
          throw new Error(`Invalid --ui-port value: "${taken.value}" (expected integer 0-65535)`);
        }
        const portNum = Number.parseInt(taken.value, 10);
        if (!Number.isSafeInteger(portNum) || portNum < 0 || portNum > 65535) {
          throw new Error(`Invalid --ui-port value: "${taken.value}" (expected integer 0-65535)`);
        }
        uiPort = portNum;
        enableUi = true;
        i = taken.nextIndex;
        break;
      }
      case '--cwd': {
        const taken = takeFlagValue(args, i, parsed);
        cwd = resolve(taken.value);
        i = taken.nextIndex;
        break;
      }
      case '--help':
      case '-h':
        console.error(HELP_TEXT);
        return;
      default:
        throw new Error(`Unknown option for proxy: ${token}`);
    }
  }

  if (hasSeparator && upstreamTokens.length === 0) {
    throw new Error('Missing upstream command after "--"');
  }

  let config: BunkerConfig;
  if (configPath) {
    config = loadBunkerConfig(cwd, configPath);
  } else if (upstreamTokens.length > 0) {
    config = cloneDefaultConfig();
  } else {
    config = loadBunkerConfig(cwd);
  }

  if (upstreamTokens.length > 0) {
    const upstreamCmd = upstreamTokens[0];
    if (!upstreamCmd) {
      throw new Error('Missing upstream command after "--"');
    }
    config.servers.push({
      name: serverName,
      command: upstreamCmd,
      args: upstreamTokens.slice(1),
      cwd,
    });
  }

  if (config.servers.length === 0) {
    throw new Error(
      'No upstream MCP servers configured. Pass "-- <cmd> [args...]" or "--config mcpbunker.config.json".',
    );
  }

  if (presets.length > 0) {
    config.presets = dedupeStrings([...config.presets, ...presets]);
  }
  if (lazyOverride !== undefined) {
    config.lazy.enabled = lazyOverride;
  }
  if (readOnly) {
    config.policy.readOnly = true;
  }
  if (allowPaths.length > 0) {
    config.policy.allowedPaths = dedupeStrings([...config.policy.allowedPaths, ...allowPaths]);
  }
  if (allowHosts.length > 0) {
    config.policy.allowedHosts = dedupeStrings([...config.policy.allowedHosts, ...allowHosts]);
  }
  if (secrets.length > 0) {
    config.vault.enabled = true;
    config.vault.secrets = [...config.vault.secrets, ...secrets];
  }
  if (auditLogPath) {
    config.audit.logFile = resolve(cwd, auditLogPath);
  }
  if (hashPinPath) {
    config.hashPinFile = resolve(cwd, hashPinPath);
  }
  if (enableUi) {
    config.dashboard.enabled = true;
  }
  if (uiPort !== undefined) {
    config.dashboard.enabled = true;
    config.dashboard.port = uiPort;
  }

  const proxy = new McpBunkerProxy({
    config,
    cwd,
    input: process.stdin,
    output: process.stdout,
    version: VERSION,
  });

  await proxy.start();

  let dashboard: DashboardServer | undefined;
  if (config.dashboard.enabled) {
    dashboard = new DashboardServer({
      host: config.dashboard.host,
      port: config.dashboard.port,
      getStats: () => proxy.getStats(),
      getEvents: (limit) => proxy.getAuditLogger().getRecent(limit),
    });
    try {
      const started = await dashboard.start();
      console.error(`[mcpbunker] Live local trace dashboard: ${started.url}`);
    } catch (err) {
      await proxy.stop();
      throw err;
    }
  }

  const stats = proxy.getStats();
  console.error(
    `[mcpbunker] Ready (v${VERSION}, servers=${stats.servers.length}, tools=${stats.tokenSavings.upstreamToolCount}, lazy=${stats.tokenSavings.lazyActive ? 'on' : 'off'}, saved=${stats.tokenSavings.savedPercent}%)`,
  );

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    try {
      await proxy.stop();
      if (dashboard) {
        await dashboard.stop();
      }
    } catch (err) {
      console.error(
        `[mcpbunker] Error during shutdown (${signal}): ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      await flushStdout();
      process.exit(0);
    }
  };

  process.once('SIGINT', () => {
    void shutdown('SIGINT');
  });
  process.once('SIGTERM', () => {
    void shutdown('SIGTERM');
  });
  process.stdin.once('end', () => {
    setImmediate(() => {
      void shutdown('stdin-end');
    });
  });
}

async function main(argv: string[]): Promise<void> {
  const command = argv[0];
  if (!command || command === '--help' || command === '-h' || command === 'help') {
    console.log(HELP_TEXT);
    return;
  }
  if (command === '--version' || command === '-v' || command === 'version') {
    console.log(VERSION);
    return;
  }

  const rest = argv.slice(1);
  switch (command) {
    case 'proxy':
      await handleProxyCommand(rest);
      return;
    case 'wrap':
      handleWrapCommand(rest);
      return;
    case 'unwrap':
      handleUnwrapCommand(rest);
      return;
    case 'init':
      handleInitCommand(rest);
      return;
    case 'presets':
      handlePresetsCommand(rest);
      return;
    default:
      throw new Error(`Unknown command "${command}". Run "mcpbunker --help" for usage.`);
  }
}

void main(process.argv.slice(2)).catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`[mcpbunker] Error: ${message}`);
  process.exit(1);
});
