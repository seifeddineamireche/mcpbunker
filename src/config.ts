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
    '**/.env',
    '**/.env.*',
    '**/id_rsa',
    '**/id_ed25519',
    '/proc/self/environ',
    '/proc/*/environ',
  ],
  allowedHosts: [],
  blockPrivateIps: true,
  argDenyRules: [],
  maxCallsPerMinute: 120,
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

  const rawText = readFileSync(targetPath, 'utf8');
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

  return cfg;
}
