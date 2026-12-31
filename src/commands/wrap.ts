import { randomBytes } from 'node:crypto';
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, normalize, resolve } from 'node:path';
import { BUILTIN_PRESETS } from '../security/presets.js';
import { VERSION } from '../version.js';

/** This exact version on npm, so that a wrapped config never moves to another version on its own. */
export const BUNKER_NPX_SPEC = `mcpbunker@${VERSION}`;
const NPX_ARGS = ['-y', BUNKER_NPX_SPEC];

export type ClientKind =
  | 'claude-code-project'
  | 'claude-code-user'
  | 'claude-desktop'
  | 'cursor-project'
  | 'cursor-user'
  | 'vscode-workspace'
  | 'vscode-user'
  | 'gemini-project'
  | 'gemini-user';

export interface DiscoveredClientConfig {
  client: ClientKind;
  label: string;
  path: string;
  serversKey: 'mcpServers' | 'servers';
  exists: boolean;
}

export interface DiscoverOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
}

export interface WrapOptions {
  presets?: string[];
  readOnly?: boolean;
  noLazy?: boolean;
  bunkerBin?: string;
  dryRun?: boolean;
  cwd?: string;
}

export interface WrapResult {
  configPath: string;
  backupPath?: string;
  wrapped: string[];
  skippedAlreadyWrapped: string[];
  skippedRemote: string[];
  changed: boolean;
  dryRun: boolean;
  outputJson: string;
}

export interface UnwrapOptions {
  dryRun?: boolean;
  cwd?: string;
}

export interface UnwrapResult {
  configPath: string;
  unwrapped: string[];
  skippedNotWrapped: string[];
  changed: boolean;
  dryRun: boolean;
  outputJson: string;
}

const KNOWN_PROXY_VALUE_FLAGS = new Set([
  '--name',
  '--preset',
  '--config',
  '--allow-path',
  '--allow-host',
  '--secret',
  '--audit-log',
  '--hash-pins',
  '--ui-port',
  '--cwd',
]);

const KNOWN_PROXY_BOOL_FLAGS = new Set(['--readonly', '--lazy', '--no-lazy', '--ui']);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function normalizePathForCompare(p: string, platform: NodeJS.Platform = process.platform): string {
  const normalized = normalize(resolve(p)).replace(/[\\/]+$/, '');
  return platform === 'win32' ? normalized.toLowerCase() : normalized;
}

function getAppConfigBase(
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
  home: string,
): { claudeDesktop: string; vscodeUser: string } {
  if (platform === 'win32') {
    const appData = env['APPDATA'] && env['APPDATA'].trim().length > 0
      ? env['APPDATA']
      : join(home, 'AppData', 'Roaming');
    return {
      claudeDesktop: join(appData, 'Claude', 'claude_desktop_config.json'),
      vscodeUser: join(appData, 'Code', 'User', 'mcp.json'),
    };
  }
  if (platform === 'darwin') {
    const appSupport = join(home, 'Library', 'Application Support');
    return {
      claudeDesktop: join(appSupport, 'Claude', 'claude_desktop_config.json'),
      vscodeUser: join(appSupport, 'Code', 'User', 'mcp.json'),
    };
  }
  const xdgConfig = env['XDG_CONFIG_HOME'] && env['XDG_CONFIG_HOME'].trim().length > 0
    ? env['XDG_CONFIG_HOME']
    : join(home, '.config');
  return {
    claudeDesktop: join(xdgConfig, 'Claude', 'claude_desktop_config.json'),
    vscodeUser: join(xdgConfig, 'Code', 'User', 'mcp.json'),
  };
}

export function discoverClientConfigs(
  cwd: string,
  options: DiscoverOptions = {},
): DiscoveredClientConfig[] {
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const home = options.homeDir ?? homedir();
  const absCwd = resolve(cwd);
  const { claudeDesktop, vscodeUser } = getAppConfigBase(platform, env, home);

  const candidates: Array<Omit<DiscoveredClientConfig, 'exists'>> = [
    {
      client: 'claude-code-project',
      label: 'Claude Code (project)',
      path: resolve(absCwd, '.mcp.json'),
      serversKey: 'mcpServers',
    },
    {
      client: 'claude-code-user',
      label: 'Claude Code (user)',
      path: join(home, '.claude.json'),
      serversKey: 'mcpServers',
    },
    {
      client: 'claude-desktop',
      label: 'Claude Desktop',
      path: claudeDesktop,
      serversKey: 'mcpServers',
    },
    {
      client: 'cursor-project',
      label: 'Cursor (project)',
      path: resolve(absCwd, '.cursor', 'mcp.json'),
      serversKey: 'mcpServers',
    },
    {
      client: 'cursor-user',
      label: 'Cursor (user)',
      path: join(home, '.cursor', 'mcp.json'),
      serversKey: 'mcpServers',
    },
    {
      client: 'vscode-workspace',
      label: 'VS Code (workspace)',
      path: resolve(absCwd, '.vscode', 'mcp.json'),
      serversKey: 'servers',
    },
    {
      client: 'vscode-user',
      label: 'VS Code (user)',
      path: vscodeUser,
      serversKey: 'servers',
    },
    {
      client: 'gemini-project',
      label: 'Gemini CLI (project)',
      path: resolve(absCwd, '.gemini', 'settings.json'),
      serversKey: 'mcpServers',
    },
    {
      client: 'gemini-user',
      label: 'Gemini CLI (user)',
      path: join(home, '.gemini', 'settings.json'),
      serversKey: 'mcpServers',
    },
  ];

  return candidates.map((entry) => ({
    ...entry,
    exists: existsSync(entry.path),
  }));
}

function validatePresets(presets?: string[]): string[] {
  if (!presets || presets.length === 0) return [];
  const validated: string[] = [];
  for (const raw of presets) {
    const cleaned = raw.trim();
    if (cleaned.length === 0) continue;
    const normalized = cleaned.toLowerCase();
    if (!Object.prototype.hasOwnProperty.call(BUILTIN_PRESETS, normalized)) {
      throw new Error(
        `Unknown policy preset "${raw}". Available presets: ${Object.keys(BUILTIN_PRESETS).join(', ')}`,
      );
    }
    validated.push(normalized);
  }
  return validated;
}

export function findWrappedSeparatorIndex(command: string, args: string[]): number {
  let proxyIdx = -1;
  for (let j = 0; j < args.length; j += 1) {
    const token = args[j];
    if (token === '--') break;
    if (token === 'proxy') {
      proxyIdx = j;
      break;
    }
  }
  if (proxyIdx === -1) return -1;

  // Scan proxy flags statefully so values like `--name --` or `--name=--`
  // never confuse the `--` separator search.
  let i = proxyIdx + 1;
  let sepIdx = -1;
  let hasNameFlag = false;
  while (i < args.length) {
    const token = args[i];
    if (token === undefined) return -1;
    if (token === '--') {
      sepIdx = i;
      break;
    }
    const eqIdx = token.indexOf('=');
    if (eqIdx !== -1 && token.startsWith('--')) {
      const flagName = token.slice(0, eqIdx);
      if (!KNOWN_PROXY_VALUE_FLAGS.has(flagName)) return -1;
      if (flagName === '--name') hasNameFlag = true;
      i += 1;
      continue;
    }
    if (KNOWN_PROXY_BOOL_FLAGS.has(token)) {
      i += 1;
      continue;
    }
    if (KNOWN_PROXY_VALUE_FLAGS.has(token)) {
      if (i + 1 >= args.length) return -1;
      if (token === '--name') hasNameFlag = true;
      i += 2;
      continue;
    }
    return -1;
  }

  if (sepIdx === -1 || sepIdx + 1 >= args.length) return -1;

  const cmdLower = basename(command).toLowerCase();
  const cmdIsBunker =
    cmdLower === 'mcpbunker' ||
    cmdLower === 'mcpbunker.cmd' ||
    cmdLower === 'mcpbunker.exe' ||
    command.toLowerCase().includes('mcpbunker');

  const beforeProxy = args.slice(0, proxyIdx);
  const hasBunkerPackageArg = beforeProxy.some(
    (arg) => /^mcpbunker(?:@.+)?$/i.test(arg) || arg.toLowerCase().includes('mcpbunker'),
  );

  if (cmdIsBunker || hasBunkerPackageArg) {
    return sepIdx;
  }

  // Also support arbitrary custom binary paths (e.g. --bin /custom/path/bunker)
  // when invoking `proxy --name <server> ... -- <orig>`
  if (proxyIdx === 0 && hasNameFlag) {
    return sepIdx;
  }

  return -1;
}

export function isWrappedServerEntry(entry: unknown): boolean {
  if (!isPlainObject(entry)) return false;
  const command = entry['command'];
  const args = entry['args'];
  if (typeof command !== 'string' || !Array.isArray(args)) return false;
  const strArgs = args.filter((a): a is string => typeof a === 'string');
  if (strArgs.length !== args.length) return false;
  return findWrappedSeparatorIndex(command, strArgs) !== -1;
}

function isRemoteServerEntry(entry: Record<string, unknown>): boolean {
  const serverType = typeof entry['type'] === 'string' ? entry['type'].toLowerCase() : undefined;
  if (serverType && serverType !== 'stdio') {
    return true;
  }
  const hasCommand = typeof entry['command'] === 'string' && entry['command'].trim().length > 0;
  if (!hasCommand) {
    if (
      typeof entry['url'] === 'string' ||
      typeof entry['serverUrl'] === 'string' ||
      typeof entry['httpUrl'] === 'string'
    ) {
      return true;
    }
  }
  return false;
}

/** Client configs may hold numbers and booleans in `args`; they are kept, as the text they stand for. */
function readArgs(rawArgs: unknown): string[] {
  if (!Array.isArray(rawArgs)) return [];
  return rawArgs
    .filter((a) => typeof a === 'string' || typeof a === 'number' || typeof a === 'boolean')
    .map((a) => String(a));
}

function buildWrappedCommandAndArgs(
  serverName: string,
  origCommand: string,
  origArgs: string[],
  options: WrapOptions,
): { command: string; args: string[] } {
  const usesBin = options.bunkerBin !== undefined && options.bunkerBin.trim().length > 0;
  // A Windows config that starts its server through `cmd /c` does so because its client cannot start
  // `npx` directly, so the wrapped command has to go through `cmd /c` as well.
  const throughCmd =
    !usesBin &&
    /^cmd(?:\.exe)?$/i.test(origCommand.split(/[\\/]/).pop() ?? '') &&
    /^\/c$/i.test(origArgs[0] ?? '');
  const command = usesBin ? options.bunkerBin!.trim() : throughCmd ? origCommand : 'npx';

  const args: string[] = usesBin
    ? ['proxy']
    : throughCmd
      ? ['/c', 'npx', ...NPX_ARGS, 'proxy']
      : [...NPX_ARGS, 'proxy'];

  args.push(`--name=${serverName}`);

  if (options.presets && options.presets.length > 0) {
    for (const preset of options.presets) {
      const cleaned = preset.trim();
      if (cleaned.length > 0) {
        args.push('--preset', cleaned);
      }
    }
  }

  if (options.readOnly) {
    args.push('--readonly');
  }

  if (options.noLazy) {
    args.push('--no-lazy');
  }

  args.push('--', origCommand, ...origArgs);
  return { command, args };
}

interface ServerMapTarget {
  map: Record<string, unknown>;
  isVsCode: boolean;
  labelPrefix: string;
}

function collectServerMaps(
  root: Record<string, unknown>,
  configPath: string,
  cwd?: string,
): ServerMapTarget[] {
  const targets: ServerMapTarget[] = [];

  if (isPlainObject(root['mcpServers'])) {
    targets.push({
      map: root['mcpServers'],
      isVsCode: false,
      labelPrefix: '',
    });
  }

  if (isPlainObject(root['servers'])) {
    targets.push({
      map: root['servers'],
      isVsCode: true,
      labelPrefix: '',
    });
  }

  // Claude Code user config (~/.claude.json) stores per-project servers under projects[absCwd].mcpServers
  if (isPlainObject(root['projects'])) {
    const projects = root['projects'];
    const targetCwd = cwd ? normalizePathForCompare(cwd) : undefined;
    const isClaudeUserFile = basename(configPath).toLowerCase() === '.claude.json';

    for (const [projectKey, projectVal] of Object.entries(projects)) {
      if (!isPlainObject(projectVal) || !isPlainObject(projectVal['mcpServers'])) continue;
      if (targetCwd) {
        const normalizedKey = normalizePathForCompare(projectKey);
        if (normalizedKey === targetCwd || projectKey === cwd) {
          targets.push({
            map: projectVal['mcpServers'],
            isVsCode: false,
            labelPrefix: `${projectKey}:`,
          });
        }
      } else if (isClaudeUserFile) {
        // When no cwd filter is supplied, check process.cwd() for ~/.claude.json
        const normalizedKey = normalizePathForCompare(projectKey);
        if (normalizedKey === normalizePathForCompare(process.cwd())) {
          targets.push({
            map: projectVal['mcpServers'],
            isVsCode: false,
            labelPrefix: `${projectKey}:`,
          });
        }
      }
    }
  }

  return targets;
}

function sleepSync(ms: number): void {
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  } catch {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      // Fallback wait if SharedArrayBuffer is unavailable
    }
  }
}

function atomicWriteFile(filePath: string, content: string): void {
  const targetPath = existsSync(filePath) ? realpathSync(filePath) : filePath;
  let fileMode = 0o600;
  if (existsSync(targetPath)) {
    try {
      fileMode = statSync(targetPath).mode & 0o777;
    } catch {
      fileMode = 0o600;
    }
  }

  const dir = dirname(targetPath);
  mkdirSync(dir, { recursive: true });
  const tmpPath = join(
    dir,
    `.${basename(targetPath)}.mcpbunker.tmp.${process.pid}.${randomBytes(6).toString('hex')}`,
  );
  try {
    writeFileSync(tmpPath, content, { encoding: 'utf8', mode: fileMode });
    try {
      chmodSync(tmpPath, fileMode);
    } catch {
      // Expected: chmod may be unsupported or a no-op on Windows filesystems
    }

    const maxAttempts = process.platform === 'win32' ? 5 : 1;
    for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
      try {
        renameSync(tmpPath, targetPath);
        return;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | undefined)?.code;
        if (attempt + 1 < maxAttempts && (code === 'EPERM' || code === 'EBUSY')) {
          sleepSync(25 * (attempt + 1));
          continue;
        }
        throw err;
      }
    }
  } catch (err) {
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // Expected: best-effort cleanup of temp file after failed atomic write
    }
    throw err;
  }
}

/**
 * Strips UTF-8 BOM, JSONC comments (`//` and `/* ... *\/`), and trailing commas
 * outside of JSON string literals so VS Code and editor-authored MCP configs parse cleanly.
 */
function stripJsonc(raw: string): string {
  const input = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  let noComments = '';
  let inString = false;
  let i = 0;

  while (i < input.length) {
    const ch = input[i];
    if (inString) {
      if (ch === '\\') {
        noComments += ch;
        if (i + 1 < input.length) {
          noComments += input[i + 1];
          i += 2;
        } else {
          i += 1;
        }
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      noComments += ch;
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      noComments += ch;
      i += 1;
      continue;
    }

    if (ch === '/' && input[i + 1] === '/') {
      i += 2;
      while (i < input.length && input[i] !== '\n' && input[i] !== '\r') {
        i += 1;
      }
      continue;
    }

    if (ch === '/' && input[i + 1] === '*') {
      i += 2;
      let closed = false;
      while (i < input.length) {
        if (input[i] === '*' && input[i + 1] === '/') {
          i += 2;
          closed = true;
          break;
        }
        if (input[i] === '\n' || input[i] === '\r') {
          noComments += input[i];
        }
        i += 1;
      }
      if (!closed) {
        throw new Error('Unterminated block comment');
      }
      continue;
    }

    noComments += ch;
    i += 1;
  }

  let out = '';
  inString = false;
  i = 0;
  while (i < noComments.length) {
    const ch = noComments[i];
    if (inString) {
      if (ch === '\\') {
        out += ch;
        if (i + 1 < noComments.length) {
          out += noComments[i + 1];
          i += 2;
        } else {
          i += 1;
        }
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === ',') {
      let j = i + 1;
      while (
        j < noComments.length &&
        (noComments[j] === ' ' ||
          noComments[j] === '\t' ||
          noComments[j] === '\n' ||
          noComments[j] === '\r')
      ) {
        j += 1;
      }
      if (noComments[j] === '}' || noComments[j] === ']') {
        i += 1;
        continue;
      }
    }

    out += ch;
    i += 1;
  }

  return out;
}

function parseJsonConfigFile(configPath: string): Record<string, unknown> {
  if (!existsSync(configPath)) {
    throw new Error(`Config file not found: ${configPath}`);
  }
  const raw = readFileSync(configPath, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripJsonc(raw));
  } catch (err) {
    throw new Error(
      `Invalid JSON in ${configPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`Expected top-level JSON object in ${configPath}`);
  }
  return parsed;
}

export function wrapConfigFile(configPath: string, options: WrapOptions = {}): WrapResult {
  const validatedPresets = validatePresets(options.presets);
  const effectiveOptions: WrapOptions = {
    ...options,
    presets: validatedPresets,
  };
  const absPath = resolve(configPath);
  const root = parseJsonConfigFile(absPath);
  const targets = collectServerMaps(root, absPath, effectiveOptions.cwd);

  const wrapped: string[] = [];
  const skippedAlreadyWrapped: string[] = [];
  const skippedRemote: string[] = [];

  for (const target of targets) {
    for (const [serverName, rawEntry] of Object.entries(target.map)) {
      if (!isPlainObject(rawEntry)) continue;
      const displayName = `${target.labelPrefix}${serverName}`;

      if (isRemoteServerEntry(rawEntry)) {
        skippedRemote.push(displayName);
        continue;
      }

      const command = rawEntry['command'];
      if (typeof command !== 'string' || command.trim().length === 0) {
        continue;
      }

      const rawArgs = readArgs(rawEntry['args']);

      if (findWrappedSeparatorIndex(command, rawArgs) !== -1) {
        skippedAlreadyWrapped.push(displayName);
        continue;
      }

      const next = buildWrappedCommandAndArgs(serverName, command, rawArgs, effectiveOptions);
      const updatedEntry: Record<string, unknown> = {
        ...rawEntry,
        command: next.command,
        args: next.args,
      };

      // Preserve VS Code "type": "stdio" explicitly when present (and keep inputs/envFile untouched)
      if (target.isVsCode && rawEntry['type'] === 'stdio') {
        updatedEntry['type'] = 'stdio';
      }

      target.map[serverName] = updatedEntry;
      wrapped.push(displayName);
    }
  }

  const changed = wrapped.length > 0;
  const dryRun = Boolean(effectiveOptions.dryRun);
  const outputJson = `${JSON.stringify(root, null, 2)}\n`;
  let backupPath: string | undefined;

  if (changed && !dryRun) {
    const candidateBackup = `${absPath}.mcpbunker.bak`;
    if (!existsSync(candidateBackup)) {
      copyFileSync(absPath, candidateBackup);
      try {
        const origMode = statSync(realpathSync(absPath)).mode & 0o777;
        chmodSync(candidateBackup, origMode);
      } catch {
        // Expected: best-effort permission preservation for backup file
      }
    }
    backupPath = candidateBackup;
    atomicWriteFile(absPath, outputJson);
  }

  return {
    configPath: absPath,
    backupPath,
    wrapped,
    skippedAlreadyWrapped,
    skippedRemote,
    changed,
    dryRun,
    outputJson,
  };
}

export function unwrapConfigFile(configPath: string, options: UnwrapOptions = {}): UnwrapResult {
  const absPath = resolve(configPath);
  const root = parseJsonConfigFile(absPath);
  const targets = collectServerMaps(root, absPath, options.cwd);

  const unwrapped: string[] = [];
  const skippedNotWrapped: string[] = [];

  for (const target of targets) {
    for (const [serverName, rawEntry] of Object.entries(target.map)) {
      if (!isPlainObject(rawEntry)) continue;
      const displayName = `${target.labelPrefix}${serverName}`;

      const command = rawEntry['command'];
      const rawArgs = readArgs(rawEntry['args']);

      if (typeof command !== 'string') {
        skippedNotWrapped.push(displayName);
        continue;
      }

      const sepIdx = findWrappedSeparatorIndex(command, rawArgs);
      if (sepIdx === -1) {
        skippedNotWrapped.push(displayName);
        continue;
      }

      const origCommand = rawArgs[sepIdx + 1];
      if (!origCommand) {
        skippedNotWrapped.push(displayName);
        continue;
      }
      const origArgs = rawArgs.slice(sepIdx + 2);

      const restoredEntry: Record<string, unknown> = {
        ...rawEntry,
        command: origCommand,
        args: origArgs,
      };

      target.map[serverName] = restoredEntry;
      unwrapped.push(displayName);
    }
  }

  const changed = unwrapped.length > 0;
  const dryRun = Boolean(options.dryRun);
  const outputJson = `${JSON.stringify(root, null, 2)}\n`;

  if (changed && !dryRun) {
    atomicWriteFile(absPath, outputJson);
  }

  return {
    configPath: absPath,
    unwrapped,
    skippedNotWrapped,
    changed,
    dryRun,
    outputJson,
  };
}
