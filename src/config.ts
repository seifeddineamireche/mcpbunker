import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { BunkerConfig, PolicyConfig, UpstreamServerConfig } from './types.js';

export const DEFAULT_POLICY: PolicyConfig = {
  readOnly: false,
  allowTools: [],
  denyTools: [],
  blockDestructiveSql: true,
  blockDangerousShell: true,
  allowedPaths: [],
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
    '/proc/self/environ',
    '/proc/*/environ',
  ],
  allowedHosts: [],
  blockPrivateIps: true,
  argDenyRules: [],
  maxCallsPerMinute: 120,
  inspectTextContent: false,
  pinToolHashes: true,
  blockPromptInjectionInDescriptions: true,
};

export const DEFAULT_BUNKER_CONFIG: BunkerConfig = {
  servers: [],
  presets: [],
  policy: { ...DEFAULT_POLICY },
  vault: {
    enabled: true,
    secrets: [],
    canaryPrefix: 'bkr_canary_',
    scrubResponses: true,
    blockCanaryExfiltration: true,
  },
  lazy: {
    enabled: true,
    thresholdTools: 6,
    maxDescriptionChars: 180,
  },
  dashboard: {
    enabled: false,
    port: 4318,
    host: '127.0.0.1',
  },
  audit: {
    maxMemoryEvents: 500,
  },
  requestTimeoutMs: 30_000,
};

export function cloneDefaultConfig(): BunkerConfig {
  return {
    servers: [],
    presets: [],
    policy: {
      ...DEFAULT_POLICY,
      allowTools: [...DEFAULT_POLICY.allowTools],
      denyTools: [...DEFAULT_POLICY.denyTools],
      allowedPaths: [...DEFAULT_POLICY.allowedPaths],
      deniedPaths: [...DEFAULT_POLICY.deniedPaths],
      allowedHosts: [...DEFAULT_POLICY.allowedHosts],
      argDenyRules: [...DEFAULT_POLICY.argDenyRules],
    },
    vault: {
      ...DEFAULT_BUNKER_CONFIG.vault,
      secrets: [],
    },
    lazy: { ...DEFAULT_BUNKER_CONFIG.lazy },
    dashboard: { ...DEFAULT_BUNKER_CONFIG.dashboard },
    audit: { ...DEFAULT_BUNKER_CONFIG.audit },
    requestTimeoutMs: DEFAULT_BUNKER_CONFIG.requestTimeoutMs,
  };
}

/** The shape of one config value. It says the same as schema.json, which editors use. */
type Shape =
  | 'string'
  | 'boolean'
  | 'strings'
  | { int: readonly [min: number, max?: number] }
  | { oneOf: readonly string[] }
  | { list: Shape }
  | { map: Shape }
  | { keys: Readonly<Record<string, Shape>>; required?: readonly string[] };

const SERVER_KEYS: Readonly<Record<string, Shape>> = {
  type: { oneOf: ['stdio'] },
  command: 'string',
  args: 'strings',
  env: { map: 'string' },
  cwd: 'string',
  presets: 'strings',
};
const SERVER_MAP: Shape = { map: { keys: SERVER_KEYS, required: ['command'] } };
const SERVER_LIST: Shape = {
  list: { keys: { name: 'string', ...SERVER_KEYS }, required: ['name', 'command'] },
};

export const CONFIG_KEYS: Readonly<Record<string, Shape>> = {
  $schema: 'string',
  servers: SERVER_MAP,
  mcpServers: SERVER_MAP,
  presets: 'strings',
  policy: {
    keys: {
      readOnly: 'boolean',
      allowTools: 'strings',
      denyTools: 'strings',
      blockDestructiveSql: 'boolean',
      blockDangerousShell: 'boolean',
      allowedPaths: 'strings',
      deniedPaths: 'strings',
      allowedHosts: 'strings',
      blockPrivateIps: 'boolean',
      argDenyRules: {
        list: {
          keys: { toolPattern: 'string', argPath: 'string', denyPattern: 'string', reason: 'string', storedText: 'boolean', caseSensitive: 'boolean' },
          required: ['toolPattern', 'denyPattern', 'reason'],
        },
      },
      maxCallsPerMinute: { int: [1] },
      inspectTextContent: 'boolean',
      pinToolHashes: 'boolean',
      blockPromptInjectionInDescriptions: 'boolean',
    },
  },
  vault: {
    keys: {
      enabled: 'boolean',
      canaryPrefix: 'string',
      scrubResponses: 'boolean',
      blockCanaryExfiltration: 'boolean',
      secrets: {
        list: {
          keys: { name: 'string', envVar: 'string', allowedServers: 'strings' },
          required: ['name', 'envVar'],
        },
      },
    },
  },
  lazy: {
    keys: { enabled: 'boolean', thresholdTools: { int: [0] }, maxDescriptionChars: { int: [40] } },
  },
  dashboard: {
    keys: {
      enabled: 'boolean',
      port: { int: [0, 65535] },
      host: { oneOf: ['127.0.0.1', 'localhost', '::1'] },
    },
  },
  audit: { keys: { logFile: 'string', maxMemoryEvents: { int: [10, 10_000] } } },
  hashPinFile: 'string',
  requestTimeoutMs: { int: [1000] },
  toolCallTimeoutMs: { int: [1000] },
};

function sameLetters(a: string, b: string): boolean {
  const plain = (s: string): string => s.toLowerCase().replace(/[^a-z]|s$/g, '');
  return plain(a) === plain(b);
}

/** Collects what is wrong with a value, in words that name the exact place in the file. */
function findShapeErrors(value: unknown, shape: Shape, path: string, errors: string[]): void {
  if (shape === 'string' || shape === 'boolean') {
    if (typeof value !== shape) errors.push(`"${path}" must be a ${shape}`);
    return;
  }
  if (shape === 'strings') {
    if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
      errors.push(`"${path}" must be a list of strings, such as ["a", "b"]`);
    }
    return;
  }
  if ('int' in shape) {
    const [min, max] = shape.int;
    if (
      typeof value !== 'number' ||
      !Number.isInteger(value) ||
      value < min ||
      (max !== undefined && value > max)
    ) {
      errors.push(`"${path}" must be a whole number ${max === undefined ? `of ${min} or more` : `from ${min} to ${max}`}`);
    }
    return;
  }
  if ('oneOf' in shape) {
    if (typeof value !== 'string' || !shape.oneOf.includes(value)) {
      errors.push(`"${path}" must be ${shape.oneOf.map((v) => `"${v}"`).join(' or ')}`);
    }
    return;
  }
  if ('list' in shape) {
    if (!Array.isArray(value)) {
      errors.push(`"${path}" must be a list`);
      return;
    }
    value.forEach((item, i) => findShapeErrors(item, shape.list, `${path}[${i}]`, errors));
    return;
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    errors.push(`"${path}" must be an object`);
    return;
  }
  const entries = Object.entries(value as Record<string, unknown>);
  const at = (key: string): string => (path.length > 0 ? `${path}.${key}` : key);
  if ('map' in shape) {
    for (const [key, item] of entries) findShapeErrors(item, shape.map, at(key), errors);
    return;
  }
  const known = Object.keys(shape.keys);
  for (const [key, item] of entries) {
    if (!Object.prototype.hasOwnProperty.call(shape.keys, key)) {
      const similar = known.find((k) => sameLetters(k, key));
      errors.push(`unknown setting "${at(key)}"${similar ? ` (did you mean "${similar}"?)` : ''}`);
      continue;
    }
    findShapeErrors(item, shape.keys[key]!, at(key), errors);
  }
  for (const key of shape.required ?? []) {
    if (!(key in (value as Record<string, unknown>))) errors.push(`"${at(key)}" is missing`);
  }
}

/**
 * A firewall must not start with a rule that it did not understand: a misspelled `readOnly`, or an
 * `allowedPaths` that is not a list, would otherwise leave the door open without a word.
 */
function assertValidConfig(root: Record<string, unknown>, file: string): void {
  const errors: string[] = [];
  const keys = Array.isArray(root['servers']) ? { ...CONFIG_KEYS, servers: SERVER_LIST } : CONFIG_KEYS;
  findShapeErrors(root, { keys }, '', errors);
  if (root['servers'] !== undefined && root['mcpServers'] !== undefined) {
    errors.push('use "servers" or "mcpServers", not both');
  }
  const vault = root['vault'] as Record<string, unknown> | undefined;
  const prefix = vault?.['canaryPrefix'];
  if (typeof prefix === 'string' && !/^[A-Za-z0-9_-]{3,24}$/.test(prefix)) {
    errors.push('"vault.canaryPrefix" must be 3 to 24 letters, digits, "_" or "-"');
  }
  if (errors.length > 0) {
    throw new Error(`Invalid config in ${file}:\n${errors.map((e) => `  - ${e}`).join('\n')}`);
  }
}

const CONFIG_FILENAMES = ['mcpbunker.config.json', '.mcpbunkerrc.json', '.mcpbunker.json'];

function parseServerList(raw: unknown): UpstreamServerConfig[] {
  const result: UpstreamServerConfig[] = [];
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (!item || typeof item !== 'object') continue;
      const obj = item as Record<string, unknown>;
      if (typeof obj['name'] === 'string' && typeof obj['command'] === 'string') {
        result.push({
          name: obj['name'],
          command: obj['command'],
          args: Array.isArray(obj['args']) ? obj['args'].filter((a): a is string => typeof a === 'string') : [],
          env:
            obj['env'] && typeof obj['env'] === 'object' && !Array.isArray(obj['env'])
              ? Object.fromEntries(
                  Object.entries(obj['env'] as Record<string, unknown>).filter(
                    (entry): entry is [string, string] => typeof entry[1] === 'string',
                  ),
                )
              : undefined,
          cwd: typeof obj['cwd'] === 'string' ? obj['cwd'] : undefined,
          presets: Array.isArray(obj['presets'])
            ? obj['presets'].filter((p): p is string => typeof p === 'string')
            : undefined,
        });
      }
    }
  } else if (raw && typeof raw === 'object') {
    for (const [name, item] of Object.entries(raw as Record<string, unknown>)) {
      if (!item || typeof item !== 'object') continue;
      const obj = item as Record<string, unknown>;
      if (typeof obj['command'] === 'string') {
        result.push({
          name,
          command: obj['command'],
          args: Array.isArray(obj['args']) ? obj['args'].filter((a): a is string => typeof a === 'string') : [],
          env:
            obj['env'] && typeof obj['env'] === 'object' && !Array.isArray(obj['env'])
              ? Object.fromEntries(
                  Object.entries(obj['env'] as Record<string, unknown>).filter(
                    (entry): entry is [string, string] => typeof entry[1] === 'string',
                  ),
                )
              : undefined,
          cwd: typeof obj['cwd'] === 'string' ? obj['cwd'] : undefined,
          presets: Array.isArray(obj['presets'])
            ? obj['presets'].filter((p): p is string => typeof p === 'string')
            : undefined,
        });
      }
    }
  }
  return result;
}

export function loadBunkerConfig(cwd: string, explicitPath?: string): BunkerConfig {
  const cfg = cloneDefaultConfig();
  let targetPath: string | undefined;

  if (explicitPath) {
    targetPath = resolve(cwd, explicitPath);
    if (!existsSync(targetPath)) {
      throw new Error(`Config file not found: ${targetPath}`);
    }
  } else {
    for (const name of CONFIG_FILENAMES) {
      const candidate = resolve(cwd, name);
      if (existsSync(candidate)) {
        targetPath = candidate;
        break;
      }
    }
  }

  if (!targetPath) return cfg;

  // Some Windows editors put a byte order mark at the start of the file.
  const rawText = readFileSync(targetPath, 'utf8').replace(/^\uFEFF/, '');
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`Invalid JSON in ${targetPath}: ${err instanceof Error ? err.message : String(err)}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Config root in ${targetPath} must be a JSON object.`);
  }

  const obj = parsed as Record<string, unknown>;
  assertValidConfig(obj, targetPath);

  if (obj['servers'] !== undefined) {
    cfg.servers = parseServerList(obj['servers']);
  } else if (obj['mcpServers'] !== undefined) {
    cfg.servers = parseServerList(obj['mcpServers']);
  }

  const seenServerNames = new Set<string>();
  for (const srv of cfg.servers) {
    if (seenServerNames.has(srv.name)) {
      throw new Error(`Duplicate server name "${srv.name}" in ${targetPath}`);
    }
    seenServerNames.add(srv.name);
  }

  if (Array.isArray(obj['presets'])) {
    cfg.presets = obj['presets'].filter((p): p is string => typeof p === 'string');
  }

  if (obj['policy'] && typeof obj['policy'] === 'object' && !Array.isArray(obj['policy'])) {
    const p = obj['policy'] as Record<string, unknown>;
    if (typeof p['readOnly'] === 'boolean') cfg.policy.readOnly = p['readOnly'];
    if (Array.isArray(p['allowTools'])) cfg.policy.allowTools = p['allowTools'].filter((x): x is string => typeof x === 'string');
    if (Array.isArray(p['denyTools'])) cfg.policy.denyTools = p['denyTools'].filter((x): x is string => typeof x === 'string');
    if (typeof p['blockDestructiveSql'] === 'boolean') cfg.policy.blockDestructiveSql = p['blockDestructiveSql'];
    if (typeof p['blockDangerousShell'] === 'boolean') cfg.policy.blockDangerousShell = p['blockDangerousShell'];
    if (Array.isArray(p['allowedPaths'])) cfg.policy.allowedPaths = p['allowedPaths'].filter((x): x is string => typeof x === 'string');
    if (Array.isArray(p['deniedPaths'])) cfg.policy.deniedPaths = p['deniedPaths'].filter((x): x is string => typeof x === 'string');
    if (Array.isArray(p['allowedHosts'])) cfg.policy.allowedHosts = p['allowedHosts'].filter((x): x is string => typeof x === 'string');
    if (typeof p['blockPrivateIps'] === 'boolean') cfg.policy.blockPrivateIps = p['blockPrivateIps'];
    if (
      typeof p['maxCallsPerMinute'] === 'number' &&
      Number.isFinite(p['maxCallsPerMinute']) &&
      Math.floor(p['maxCallsPerMinute']) >= 1
    ) {
      cfg.policy.maxCallsPerMinute = Math.floor(p['maxCallsPerMinute']);
    }
    if (typeof p['inspectTextContent'] === 'boolean') cfg.policy.inspectTextContent = p['inspectTextContent'];
    if (typeof p['pinToolHashes'] === 'boolean') cfg.policy.pinToolHashes = p['pinToolHashes'];
    if (typeof p['blockPromptInjectionInDescriptions'] === 'boolean') {
      cfg.policy.blockPromptInjectionInDescriptions = p['blockPromptInjectionInDescriptions'];
    }
    if (Array.isArray(p['argDenyRules'])) {
      cfg.policy.argDenyRules = p['argDenyRules']
        .filter((r): r is PolicyConfig['argDenyRules'][number] => {
          if (!r || typeof r !== 'object' || Array.isArray(r)) return false;
          const rec = r as Record<string, unknown>;
          return (
            typeof rec['toolPattern'] === 'string' &&
            (rec['argPath'] === undefined || typeof rec['argPath'] === 'string') &&
            typeof rec['denyPattern'] === 'string' &&
            typeof rec['reason'] === 'string'
          );
        })
        .map((r) => ({
          toolPattern: r.toolPattern,
          ...(r.argPath !== undefined ? { argPath: r.argPath } : {}),
          denyPattern: r.denyPattern,
          reason: r.reason,
          ...(typeof r.storedText === 'boolean' ? { storedText: r.storedText } : {}),
          ...(typeof r.caseSensitive === 'boolean' ? { caseSensitive: r.caseSensitive } : {}),
        }));
    }
  }

  if (obj['vault'] && typeof obj['vault'] === 'object' && !Array.isArray(obj['vault'])) {
    const v = obj['vault'] as Record<string, unknown>;
    if (typeof v['enabled'] === 'boolean') cfg.vault.enabled = v['enabled'];
    if (typeof v['canaryPrefix'] === 'string' && /^[A-Za-z0-9_-]{3,24}$/.test(v['canaryPrefix'])) {
      cfg.vault.canaryPrefix = v['canaryPrefix'];
    }
    if (typeof v['scrubResponses'] === 'boolean') cfg.vault.scrubResponses = v['scrubResponses'];
    if (typeof v['blockCanaryExfiltration'] === 'boolean') cfg.vault.blockCanaryExfiltration = v['blockCanaryExfiltration'];
    if (Array.isArray(v['secrets'])) {
      cfg.vault.secrets = v['secrets']
        .filter(
          (s): s is { name: string; envVar: string; allowedServers?: string[] } =>
            Boolean(s) &&
            typeof s === 'object' &&
            typeof (s as Record<string, unknown>)['name'] === 'string' &&
            typeof (s as Record<string, unknown>)['envVar'] === 'string',
        )
        .map((s) => ({
          name: s.name,
          envVar: s.envVar,
          allowedServers: Array.isArray(s.allowedServers)
            ? s.allowedServers.filter((x): x is string => typeof x === 'string')
            : undefined,
        }));
    }
  }

  if (obj['lazy'] && typeof obj['lazy'] === 'object' && !Array.isArray(obj['lazy'])) {
    const l = obj['lazy'] as Record<string, unknown>;
    if (typeof l['enabled'] === 'boolean') cfg.lazy.enabled = l['enabled'];
    if (
      typeof l['thresholdTools'] === 'number' &&
      Number.isFinite(l['thresholdTools']) &&
      l['thresholdTools'] >= 0
    ) {
      cfg.lazy.thresholdTools = Math.floor(l['thresholdTools']);
    }
    if (
      typeof l['maxDescriptionChars'] === 'number' &&
      Number.isFinite(l['maxDescriptionChars']) &&
      l['maxDescriptionChars'] >= 40
    ) {
      cfg.lazy.maxDescriptionChars = Math.floor(l['maxDescriptionChars']);
    }
  }

  if (obj['dashboard'] && typeof obj['dashboard'] === 'object' && !Array.isArray(obj['dashboard'])) {
    const d = obj['dashboard'] as Record<string, unknown>;
    if (typeof d['enabled'] === 'boolean') cfg.dashboard.enabled = d['enabled'];
    if (
      typeof d['port'] === 'number' &&
      Number.isFinite(d['port']) &&
      d['port'] >= 0 &&
      d['port'] <= 65535
    ) {
      cfg.dashboard.port = Math.floor(d['port']);
    }
    // Always restrict default host to loopback unless explicitly localhost/127.0.0.1/::1
    if (typeof d['host'] === 'string' && /^(?:127\.0\.0\.1|localhost|::1)$/.test(d['host'])) {
      cfg.dashboard.host = d['host'];
    }
  }

  if (obj['audit'] && typeof obj['audit'] === 'object' && !Array.isArray(obj['audit'])) {
    const a = obj['audit'] as Record<string, unknown>;
    if (typeof a['logFile'] === 'string' && a['logFile'].trim().length > 0) {
      cfg.audit.logFile = a['logFile'].trim();
    }
    if (
      typeof a['maxMemoryEvents'] === 'number' &&
      Number.isFinite(a['maxMemoryEvents']) &&
      a['maxMemoryEvents'] >= 10
    ) {
      cfg.audit.maxMemoryEvents = Math.min(Math.floor(a['maxMemoryEvents']), 10_000);
    }
  }

  if (typeof obj['hashPinFile'] === 'string' && obj['hashPinFile'].trim().length > 0) {
    cfg.hashPinFile = obj['hashPinFile'].trim();
  }

  if (
    typeof obj['requestTimeoutMs'] === 'number' &&
    Number.isFinite(obj['requestTimeoutMs']) &&
    obj['requestTimeoutMs'] >= 1000
  ) {
    cfg.requestTimeoutMs = Math.floor(obj['requestTimeoutMs']);
  }
  if (typeof obj['toolCallTimeoutMs'] === 'number') {
    cfg.toolCallTimeoutMs = obj['toolCallTimeoutMs'];
  }

  return cfg;
}
