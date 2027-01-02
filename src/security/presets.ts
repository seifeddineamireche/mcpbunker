import type { ArgRegexRule, PolicyConfig } from '../types.js';

export interface PolicyPreset {
  name: string;
  description: string;
  policy: Partial<PolicyConfig>;
}

// Where a shell looks for the name of a program: at the start, after `;`, `&&` or `|`, and in `sh -c '...'` or
// `ssh host '...'`. `git commit -m "no git push --force"` only speaks about the command.
const COMMAND_START =
  '(?:^|[;&|\\n(`]|\\b(?:ba|z|da)?sh\\s+-[a-z]*c\\s+["\']|\\bssh\\s[^\\n;&|"\']{0,200}["\'])\\s*' +
  '(?:(?:sudo|env|time|nohup|command|exec|xargs|npx)\\s+(?:-\\S+\\s+(?:[^\\s-]\\S*\\s+)?){0,4}|\\w+=\\S*\\s+){0,5}(?:[\\w.~$/\\\\:-]{0,200}[\\\\/])?';
// The rest of the same command
const SAME_COMMAND = '[^\\n;&|]{0,500}';
const GIT =
  COMMAND_START +
  'git(?:\\.exe)?\\s+(?:-[Cc]\\s+(?:"[^"]*"|\'[^\']*\'|[^\\s"\'])+\\s+|--(?:git-dir|work-tree)(?:=|\\s+)\\S+\\s+|--?(?:no-pager|paginate|bare|literal-pathspecs|p|P)\\s+){0,8}';

function gitRule(command: string, reason: string, caseSensitive = false): ArgRegexRule {
  return {
    toolPattern: '*',
    denyPattern: GIT + command,
    reason: `Git preset blocked ${reason}`,
    storedText: false,
    ...(caseSensitive ? { caseSensitive } : {}),
  };
}

// Options before the verb, with or without a value: `kubectl -n shop --context=prod delete pod a`
const OPTIONS = '(?:-\\S+\\s+(?:[^\\s-]\\S*\\s+)?){0,8}';
const NO_DRY_RUN = `(?!${SAME_COMMAND}\\s--dry-?run(?!=(?:none|false)\\b))`;

function infraRule(command: string, reason: string): ArgRegexRule {
  return {
    toolPattern: '*',
    denyPattern: `${COMMAND_START}(?:${command})`,
    reason: `Infra preset blocked ${reason}`,
    storedText: false,
  };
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
  git: {
    name: 'git',
    description:
      'Blocks git commands and tools that lose work or rewrite history (push --force, reset --hard, clean -f, branch -D, stash drop).',
    policy: {
      argDenyRules: [
        // `--force-with-lease` stops when somebody else pushed, so it stays allowed
        gitRule(
          `push\\b${SAME_COMMAND}\\s(?:--force(?![\\w-])|-[a-z]*f[a-z]*(?![\\w-])|--mirror\\b|["']?\\+[\\w./-]+)`,
          'a forced push, which can remove the commits of others',
        ),
        gitRule(`push\\b${SAME_COMMAND}\\s(?:--delete\\b|-d\\b|["']?:[\\w./-]+)`, 'the deletion of a remote branch or tag'),
        gitRule(`reset\\b${SAME_COMMAND}\\s--hard\\b`, 'git reset --hard, which drops changes that are not committed'),
        gitRule(
          `clean\\b(?!${SAME_COMMAND}\\s(?:-[a-z]*n[a-z]*(?![\\w-])|--dry-run\\b))${SAME_COMMAND}\\s(?:-[a-z]*f|--force\\b)`,
          'git clean, which deletes files that git does not know',
        ),
        gitRule(
          `(?:checkout|switch)\\b${SAME_COMMAND}\\s(?:-f(?![\\w-])|--force\\b|--discard-changes\\b)`,
          'a forced checkout, which drops changes that are not committed',
        ),
        gitRule(
          `(?:checkout|restore)\\b(?!${SAME_COMMAND}\\s(?:--staged|-S)\\b)${SAME_COMMAND}\\s["']?(?:\\.|:/)["']?(?=\\s*(?:$|[\\n;&|)"'\`]))`,
          'the restore of all files, which drops changes that are not committed',
          true,
        ),
        gitRule(
          `branch\\b${SAME_COMMAND}\\s-[a-zA-Z]*D`,
          'the forced deletion of a branch. `git branch -d` deletes it when it is merged',
          true,
        ),
        gitRule(
          `branch\\b(?=${SAME_COMMAND}\\s(?:--delete\\b|-d\\b))${SAME_COMMAND}\\s(?:--force\\b|-f\\b)`,
          'the forced deletion of a branch. `git branch -d` deletes it when it is merged',
        ),
        gitRule('stash\\s+(?:drop|clear)\\b', 'the deletion of stashed changes'),
        gitRule(`worktree\\s+remove\\b${SAME_COMMAND}\\s(?:--force\\b|-f)`, 'the forced removal of a worktree'),
        gitRule(
          `(?:filter-branch|filter-repo|reflog\\s+(?:expire|delete)|update-ref${SAME_COMMAND}\\s-d|gc\\b${SAME_COMMAND}\\s--prune=(?:now|all))\\b`,
          'a command that rewrites history or removes the way back',
        ),
        // The tools of git servers take the same choices as arguments
        { toolPattern: '*git*push*', argPath: 'force', denyPattern: '^(?:true|always)$', reason: 'Git preset blocked a forced push' },
        { toolPattern: '*git*push*', argPath: 'delete', denyPattern: '^true$', reason: 'Git preset blocked the deletion of a remote branch or tag' },
        { toolPattern: '*git*reset*', argPath: 'mode', denyPattern: '^(?:--)?hard$', reason: 'Git preset blocked git reset --hard' },
        { toolPattern: '*git*clean*', argPath: 'force', denyPattern: '^true$', reason: 'Git preset blocked git clean' },
        { toolPattern: '*git*clean*', argPath: 'preview', denyPattern: '^false$', reason: 'Git preset blocked git clean' },
        { toolPattern: '*git*branch*', argPath: 'force', denyPattern: '^true$', reason: 'Git preset blocked a forced change of a branch' },
        { toolPattern: '*git*stash*', argPath: 'mode', denyPattern: '^(?:drop|clear)$', reason: 'Git preset blocked the deletion of stashed changes' },
      ],
    },
  },
  infra: {
    name: 'infra',
    description:
      'Blocks commands and tools that delete servers, clusters, volumes and cloud resources (kubectl, helm, terraform, docker, aws, gcloud, az).',
    policy: {
      denyTools: [
        '*kubectl_delete*',
        '*uninstall_helm*',
        '*helm*uninstall*',
        '*delete_namespace*',
        '*delete_cluster*',
        '*delete_stack*',
        '*delete_workspace*',
        '*delete_volume*',
        '*remove_volume*',
        '*terminate_instance*',
      ],
      argDenyRules: [
        infraRule(
          `(?:kubectl|oc)(?:\\.exe)?\\s+${NO_DRY_RUN}${OPTIONS}delete(?![\\w-])`,
          'the deletion of Kubernetes resources. `--dry-run=server` shows what would go',
        ),
        infraRule(
          `helm(?:\\.exe)?\\s+${NO_DRY_RUN}${OPTIONS}(?:uninstall|un|delete|del)(?![\\w-])`,
          'the removal of a Helm release',
        ),
        infraRule(
          `(?:terraform|tofu|terragrunt)(?:\\.exe)?\\s+${OPTIONS}(?:run-all\\s+)?(?:destroy(?![\\w-])|apply\\b${SAME_COMMAND}\\s--?destroy\\b|state\\s+rm\\b|workspace\\s+delete\\b)`,
          'the destruction of Terraform resources. `plan -destroy` shows what would go',
        ),
        infraRule(
          `(?:pulumi\\s+${OPTIONS}(?:destroy|stack\\s+rm)|(?:aws-)?cdk\\s+${OPTIONS}destroy|(?:serverless|sls|sst)\\s+remove|sam\\s+delete)(?![\\w-])`,
          'the destruction of a stack',
        ),
        infraRule(
          `(?:docker|podman)(?:\\.exe)?\\s+${OPTIONS}(?:system\\s+prune|volume\\s+(?:rm|remove|prune))(?![\\w-])`,
          'the deletion of container data',
        ),
        infraRule(
          `(?:docker|podman)(?:\\s+|-)compose(?:\\.exe)?\\s+${NO_DRY_RUN}${OPTIONS}down\\b${SAME_COMMAND}\\s(?:-[a-z]*v[a-z]*(?![\\w-])|--volumes\\b)`,
          'the deletion of the volumes of a Compose project',
        ),
        infraRule(
          `aws(?:\\.exe)?\\s+${NO_DRY_RUN}${OPTIONS}(?:s3\\s+(?:rb\\b|rm\\b${SAME_COMMAND}\\s--recursive\\b)|(?!s3\\s)[a-z][\\w-]*\\s+(?:delete-(?!messages?\\b|message-batch\\b)|terminate-)[\\w-]+)`,
          'the deletion of AWS resources',
        ),
        infraRule(
          `(?:gcloud|az|doctl)(?:\\.(?:cmd|exe))?\\s+${OPTIONS}(?:[a-z][\\w-]*\\s+){1,5}(?:delete|purge)(?![\\w-])`,
          'the deletion of cloud resources',
        ),
        infraRule(
          `(?:gsutil\\s+${OPTIONS}(?:rb\\b|rm\\b${SAME_COMMAND}\\s-[a-z]*r)|gcloud\\s+storage\\s+rm\\b${SAME_COMMAND}\\s(?:-r|--recursive)\\b)`,
          'the deletion of a storage bucket',
        ),
        infraRule(
          `(?:fly|flyctl)\\s+(?:apps?|volumes?|machines?)\\s+(?:destroy|delete)\\b|heroku\\s+(?:apps:destroy|pg:reset|addons:destroy)\\b`,
          'the deletion of an app or its data',
        ),
        // A Kubernetes server that takes the command in parts: `{ command: 'delete', resourceType: 'pod' }`
        {
          toolPattern: '*kubectl*',
          argPath: 'command',
          denyPattern: '^\\s*delete(?![\\w-])',
          reason: 'Infra preset blocked the deletion of Kubernetes resources',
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
