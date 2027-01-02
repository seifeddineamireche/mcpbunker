import type { ArgRegexRule, PolicyConfig } from '../types.js';

export interface PolicyPreset {
  name: string;
  description: string;
  policy: Partial<PolicyConfig>;
}

export const BUILTIN_PRESETS: Record<string, PolicyPreset> = {
  strict: {
    name: 'strict',
    description:
      'Maximum lockdown: read-only mode, destructive SQL/shell/SSRF blocking, 60 calls/min rate limit, tool hash pinning, and prompt-injection description scanning.',
    policy: {
      readOnly: true,
      blockDestructiveSql: true,
      blockDangerousShell: true,
      blockPrivateIps: true,
      maxCallsPerMinute: 60,
      inspectTextContent: true,
      pinToolHashes: true,
      blockPromptInjectionInDescriptions: true,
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
    },
  },
  readonly: {
    name: 'readonly',
    description:
      'Enables read-only mode to block mutating/destructive tools and blocks destructive SQL statements.',
    policy: {
      readOnly: true,
      blockDestructiveSql: true,
    },
  },
  postgres: {
    name: 'postgres',
    description:
      'Protects PostgreSQL/SQL servers by blocking destructive DDL/DML and denying write/admin SQL tool names while keeping read queries fast.',
    policy: {
      blockDestructiveSql: true,
      denyTools: ['*execute*', '*drop*', '*migrate*', '*truncate*', '*alter*'],
      argDenyRules: [
        {
          toolPattern: '*',
          denyPattern:
            '\\b(?:COPY\\b(?:(?!\\bCOPY\\b)[^;])*\\b(?:TO|FROM)\\s+PROGRAM|pg_read_file|pg_read_binary_file|pg_ls_dir|lo_import|lo_export)\\b',
          reason: 'Postgres preset blocked privileged file/program SQL function',
          storedText: false,
        },
      ],
    },
  },
  filesystem: {
    name: 'filesystem',
    description:
      'Denies sensitive system and credential paths (/etc, /root, ~/.ssh, ~/.aws, .env files, SSH private keys). Combine with readonly to block writes and deletes.',
    policy: {
      deniedPaths: [
        '/etc',
        '/root',
        '~/.ssh',
        '~/.aws',
        '~/.gnupg',
        '~/.kube',
        '~/.npmrc',
        '~/.netrc',
        '**/.ssh',
        '**/.aws',
        '**/.gnupg',
        '**/.kube',
        '**/.env',
        '**/.env.*',
        '**/.env*',
        '**/id_rsa',
        '**/id_ed25519',
        '**/id_ecdsa',
        '**/id_dsa',
        '/proc/self/environ',
        '/proc/*/environ',
      ],
    },
  },
  github: {
    name: 'github',
    description:
      'Denies destructive GitHub operations (repo deletion, force push, branch deletion, PR merges, secret/workflow tampering).',
    policy: {
      denyTools: [
        '*delete_repo*',
        '*delete_repository*',
        '*force_push*',
        '*delete_branch*',
        '*delete_ref*',
        '*merge_pull_request*',
        '*delete_secret*',
        '*create_or_update_repo_secret*',
        '*update_branch_protection*',
        '*delete_branch_protection*',
      ],
      argDenyRules: [
        {
          toolPattern: '*file*',
          argPath: '*path*',
          denyPattern: '(?:^|/)\\.github/workflows/',
          reason: 'GitHub preset blocked tampering with .github/workflows CI files',
        },
      ],
    },
  },
  stripe: {
    name: 'stripe',
    description:
      'Blocks live money movement and destructive billing operations (refunds, deletions, subscription cancellations, payouts, transfers).',
    policy: {
      denyTools: [
        '*create_refund*',
        '*delete_*',
        '*cancel_subscription*',
        '*create_payout*',
        '*create_transfer*',
      ],
    },
  },
  fetch: {
    name: 'fetch',
    description:
      'Enforces SSRF protection by blocking private IPs, loopback addresses, cloud metadata endpoints, and unsafe URL schemes.',
    policy: {
      blockPrivateIps: true,
      argDenyRules: [
        {
          toolPattern: '*',
          denyPattern: '(?:(?:file|gopher|dict|ftp|sftp|tftp|ldap|ldaps|ws|wss|unix|http\\+unix)://|\\bunix:/)',
          reason: 'Fetch preset blocked non-HTTP(S) URL scheme',
          storedText: false,
        },
      ],
    },
  },
  shell: {
    name: 'shell',
    description:
      'Blocks dangerous shell commands, raw bash/sh/eval invocations, and credential/environment exfiltration (cat ~/.ssh, printenv, env).',
    policy: {
      blockDangerousShell: true,
      argDenyRules: [
        {
          toolPattern: '*',
          denyPattern: '\\b(?:ba|z|da|k|c)?sh\\s+-[A-Za-z]*[ci][A-Za-z]*\\b|\\beval\\s+',
          reason: 'Shell preset blocked raw shell sub-invocation or eval execution',
          storedText: false,
        },
        {
          toolPattern: '*',
          denyPattern:
            '\\b(?:cat|head|tail|less|more|sed|awk|grep|nl|base64|strings|xxd|cp|od|hexdump|tac|rev)\\b[^\\n|&;]{0,200}(?:(?:~|\\$HOME|\\$\\{HOME\\})?[\\\\/]\\.(?:ssh|aws|gnupg|kube)|[\\\\/]etc[\\\\/](?:shadow|passwd)|[\\\\/]proc[\\\\/](?:self|\\d+)[\\\\/]environ|\\.env\\b|id_rsa|id_ed25519)',
          reason: 'Shell preset blocked credential or sensitive system file reading',
          storedText: false,
        },
        {
          toolPattern: '*',
          denyPattern:
            '(?:^|[;&|\\n]\\s*|\\$\\(\\s*|`)\\s*(?:(?:\\/[\\w/.-]*\\/)?(?:printenv|env)\\b(?:\\s*$|[\\s;|&`)\\n])|(?:export\\s+-p|declare\\s+-[A-Za-z]*[xp]|typeset\\s+-[A-Za-z]*[xp])\\b|set(?:\\s*$|\\s*[;&|)`>\\n]))|[\\\\/]proc[\\\\/](?:self|\\d+)[\\\\/]environ\\b',
          reason: 'Shell preset blocked environment variable dump (env/printenv/set/proc)',
          storedText: false,
        },
      ],
    },
  },
};

const EMPTY_ALLOWLIST_SENTINEL = '\0__mcpbunker_deny_all_empty_intersection__';

function mergeUniqueStrings(base: string[], additions?: string[]): string[] {
  if (!additions || additions.length === 0) {
    return [...base];
  }
  const seen = new Set(base);
  const out = [...base];
  for (const item of additions) {
    if (!seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

/**
 * Security-monotonic intersection for allowlists (`allowTools`, `allowedPaths`, `allowedHosts`).
 * - Empty list means unrestricted.
 * - Non-empty + empty keeps the non-empty restriction.
 * - Non-empty + non-empty returns their intersection (or a fail-closed sentinel if disjoint,
 *   never silently falling back to `[]` which would mean allow-all).
 */
function intersectAllowLists(base: string[], additions?: string[]): string[] {
  if (!additions || additions.length === 0) {
    return [...base];
  }
  if (base.length === 0) {
    return mergeUniqueStrings([], additions);
  }
  if (base.includes(EMPTY_ALLOWLIST_SENTINEL) || additions.includes(EMPTY_ALLOWLIST_SENTINEL)) {
    return [EMPTY_ALLOWLIST_SENTINEL];
  }
  const additionSet = new Set(additions);
  const intersection: string[] = [];
  const seen = new Set<string>();
  for (const item of base) {
    if (additionSet.has(item) && !seen.has(item)) {
      seen.add(item);
      intersection.push(item);
    }
  }
  return intersection.length > 0 ? intersection : [EMPTY_ALLOWLIST_SENTINEL];
}

function mergeUniqueArgRules(base: ArgRegexRule[], additions?: ArgRegexRule[]): ArgRegexRule[] {
  if (!additions || additions.length === 0) {
    return base.map((r) => ({ ...r }));
  }
  const keyOf = (r: ArgRegexRule): string =>
    `${r.toolPattern}\0${r.argPath ?? ''}\0${r.denyPattern}\0${r.storedText !== false}\0${r.caseSensitive === true}`;
  const seen = new Set(base.map(keyOf));
  const out = base.map((r) => ({ ...r }));
  for (const rule of additions) {
    const k = keyOf(rule);
    if (!seen.has(k)) {
      seen.add(k);
      out.push({ ...rule });
    }
  }
  return out;
}

/**
 * Applies one or more built-in security presets onto a PolicyConfig without mutating the input.
 * Merging is security-monotonic: presets tighten flags, lower rate limits, union deny lists,
 * and intersect non-empty allowlists.
 */
export function applyPresets(policy: PolicyConfig, presetNames: string[]): PolicyConfig {
  const merged: PolicyConfig = {
    ...policy,
    allowTools: [...policy.allowTools],
    denyTools: [...policy.denyTools],
    allowedPaths: [...policy.allowedPaths],
    deniedPaths: [...policy.deniedPaths],
    allowedHosts: [...policy.allowedHosts],
    argDenyRules: policy.argDenyRules.map((r) => ({ ...r })),
  };

  for (const rawName of presetNames) {
    const name = rawName.trim().toLowerCase();
    if (name.length === 0) continue;

    const preset = BUILTIN_PRESETS[name];
    if (!preset) {
      throw new Error(
        `Unknown policy preset "${rawName}". Available presets: ${Object.keys(BUILTIN_PRESETS).join(', ')}`,
      );
    }

    const p = preset.policy;
    if (p.readOnly) merged.readOnly = true;
    if (p.blockDestructiveSql) merged.blockDestructiveSql = true;
    if (p.blockDangerousShell) merged.blockDangerousShell = true;
    if (p.blockPrivateIps) merged.blockPrivateIps = true;
    if (p.inspectTextContent) merged.inspectTextContent = true;
    if (p.pinToolHashes) merged.pinToolHashes = true;
    if (p.blockPromptInjectionInDescriptions) merged.blockPromptInjectionInDescriptions = true;

    if (
      typeof p.maxCallsPerMinute === 'number' &&
      Number.isFinite(p.maxCallsPerMinute) &&
      Math.floor(p.maxCallsPerMinute) >= 1
    ) {
      const presetLimit = Math.floor(p.maxCallsPerMinute);
      merged.maxCallsPerMinute =
        merged.maxCallsPerMinute > 0
          ? Math.min(merged.maxCallsPerMinute, presetLimit)
          : presetLimit;
    }

    merged.allowTools = intersectAllowLists(merged.allowTools, p.allowTools);
    merged.denyTools = mergeUniqueStrings(merged.denyTools, p.denyTools);
    merged.allowedPaths = intersectAllowLists(merged.allowedPaths, p.allowedPaths);
    merged.deniedPaths = mergeUniqueStrings(merged.deniedPaths, p.deniedPaths);
    merged.allowedHosts = intersectAllowLists(merged.allowedHosts, p.allowedHosts);
    merged.argDenyRules = mergeUniqueArgRules(merged.argDenyRules, p.argDenyRules);
  }

  return merged;
}

export function listPresets(): PolicyPreset[] {
  return Object.values(BUILTIN_PRESETS).map((preset) => ({
    name: preset.name,
    description: preset.description,
    policy: {
      ...preset.policy,
      allowTools: preset.policy.allowTools ? [...preset.policy.allowTools] : undefined,
      denyTools: preset.policy.denyTools ? [...preset.policy.denyTools] : undefined,
      allowedPaths: preset.policy.allowedPaths ? [...preset.policy.allowedPaths] : undefined,
      deniedPaths: preset.policy.deniedPaths ? [...preset.policy.deniedPaths] : undefined,
      allowedHosts: preset.policy.allowedHosts ? [...preset.policy.allowedHosts] : undefined,
      argDenyRules: preset.policy.argDenyRules
        ? preset.policy.argDenyRules.map((r) => ({ ...r }))
        : undefined,
    },
  }));
}
