import { randomBytes } from 'node:crypto';
import type {
  McpCallToolResult,
  McpContentBlock,
  VaultConfig,
  VaultSecretSpec,
} from '../types.js';

const REDACTED_MARKER = '[REDACTED_BY_MCPBUNKER]';
const MAX_WALK_DEPTH = 16;
const MIN_REAL_SECRET_LEN = 4;
const MIN_ENCODED_REAL_SECRET_LEN = 8;
const MAX_BASE64_DECODE_LEN = 2 * 1024 * 1024;
const VAULT_URI_RE = /vault:\/\/([A-Za-z0-9_.-]+)/g;
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });
const NON_PRINTABLE_CTRL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/;

interface VaultEntry {
  name: string;
  envVar: string;
  realValue: string | undefined;
  canaryToken: string;
  canaryLower: string;
  canaryVariants: string[];
  realValueVariants: string[];
  allowedServers: Set<string> | undefined;
}

export interface ExfiltrationInspectResult {
  blocked: boolean;
  trippedCanary?: string;
  reason?: string;
}

export interface InspectArgsResult {
  blocked: boolean;
  trippedCanary?: string;
  resolvedArgs: Record<string, unknown>;
  reason?: string;
}

export interface ScrubToolResultOutput {
  result: McpCallToolResult;
  redactedCount: number;
  canaryLeaked: boolean;
  leakedSecretNames: string[];
}

interface GenericSecretPattern {
  label: string;
  regex: RegExp;
}

const PEM_BEGIN_RE =
  /-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|ED25519|PKCS8|ECDSA)\s+)*PRIVATE KEY-----/g;
const PEM_END_RE =
  /-----END (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|ED25519|PKCS8|ECDSA)\s+)*PRIVATE KEY-----/g;

const GENERIC_SECRET_PATTERNS: GenericSecretPattern[] = [
  {
    label: 'aws-access-key',
    regex: /\b(?:AKIA|ASIA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b/g,
  },
  {
    label: 'github-token',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b/g,
  },
  {
    label: 'anthropic-key',
    regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,200}\b/g,
  },
  {
    label: 'openai-key',
    regex: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,200}\b/g,
  },
  {
    label: 'stripe-key',
    regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,120}\b/g,
  },
  {
    label: 'google-api-key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    label: 'slack-token',
    regex: /\bxox(?:b|p|a|r|s)-[0-9A-Za-z-]{10,200}\b/g,
  },
];

// Checked ONLY on the matched token itself, never on surrounding prose.
const TOKEN_PLACEHOLDER_RE =
  /(?:YOUR_[A-Z0-9_]*KEY|PLACEHOLDER|REPLACE_ME|CHANGEME|INSERT_HERE|DUMMY_KEY|FAKE_KEY|TEST_KEY_HERE)/i;
const KNOWN_SECRET_PREFIX_RE =
  /^(?:(?:AKIA|ASIA|AIDA|AROA|ANPA|ANVA)|gh[pousr]_|github_pat_|sk-ant-(?:api\d{2}-)?|sk-(?:proj|svcacct|admin)-|(?:sk|rk)_live_|AIza|xox[bpars]-)/;
const ENTIRELY_REPEATED_CHAR_RE = /^([A-Za-z0-9])\1+$/i;

function isPlaceholderToken(matchedToken: string): boolean {
  if (matchedToken.startsWith('-----BEGIN ')) {
    return false;
  }
  if (TOKEN_PLACEHOLDER_RE.test(matchedToken)) {
    return true;
  }
  const body = matchedToken.replace(KNOWN_SECRET_PREFIX_RE, '').replace(/[-_]/g, '');
  if (body.length >= 8 && ENTIRELY_REPEATED_CHAR_RE.test(body)) {
    return true;
  }
  return false;
}

function sanitizeSecretName(name: string): string {
  const cleaned = name
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();
  return cleaned.length > 0 ? cleaned : 'secret';
}

function escapeRegex(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * The Base64 text of `value` when it stands inside a longer encoded text. Base64 works in groups of 3
 * bytes, so there are 3 forms; the characters that also depend on the neighbours are left out.
 */
function embeddedBase64Forms(value: string): string[] {
  const bytes = Buffer.from(value, 'utf8');
  if (bytes.length < MIN_ENCODED_REAL_SECRET_LEN) return [];
  const forms: string[] = [];
  for (let offset = 0; offset < 3; offset++) {
    const encoded = Buffer.concat([Buffer.alloc(offset), bytes]).toString('base64');
    const start = Math.ceil((offset * 8) / 6);
    const end = Math.floor(((offset + bytes.length) * 8) / 6);
    const core = encoded.slice(start, end);
    forms.push(core, core.replace(/\+/g, '-').replace(/\//g, '_'));
  }
  return forms;
}

function computeEncodedVariants(value: string, includeLowercase: boolean): string[] {
  const variants = new Set<string>();
  const buf = Buffer.from(value, 'utf8');
  const b64 = buf.toString('base64');
  const b64url = buf.toString('base64url');
  const hexLower = buf.toString('hex');
  const hexUpper = hexLower.toUpperCase();
  const urlEnc = encodeURIComponent(value);

  variants.add(value);
  if (includeLowercase) {
    variants.add(value.toLowerCase());
  }
  if (urlEnc !== value) {
    variants.add(urlEnc);
  }
  variants.add(b64);
  variants.add(b64url);
  variants.add(hexLower);
  variants.add(hexUpper);
  for (const form of embeddedBase64Forms(value)) {
    variants.add(form);
  }

  return Array.from(variants).sort((a, b) => b.length - a.length);
}

function safeDecodeUriOnce(text: string): string {
  if (!text.includes('%')) return text;
  try {
    return decodeURIComponent(text);
  } catch {
    return text.replace(/%([0-9a-fA-F]{2})/g, (_m, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
  }
}

function safeDecodeUriVariants(text: string, maxPasses = 2): string[] {
  const results = [text];
  if (!text.includes('%')) return results;
  let current = text;
  for (let pass = 0; pass < maxPasses; pass++) {
    const decoded = safeDecodeUriOnce(current);
    if (decoded === current) break;
    results.push(decoded);
    current = decoded;
  }
  return results;
}

function replaceAllLiteral(
  haystack: string,
  needle: string,
  replacement: string,
): { text: string; count: number } {
  if (needle.length === 0 || !haystack.includes(needle)) {
    return { text: haystack, count: 0 };
  }
  const parts = haystack.split(needle);
  return {
    text: parts.join(replacement),
    count: parts.length - 1,
  };
}

function replaceAllCaseInsensitive(
  haystack: string,
  needle: string,
  replacement: string,
): { text: string; count: number } {
  if (needle.length === 0) {
    return { text: haystack, count: 0 };
  }
  const needleLower = needle.toLowerCase();
  const hayLower = haystack.toLowerCase();
  if (!hayLower.includes(needleLower)) {
    return { text: haystack, count: 0 };
  }
  if (hayLower.length !== haystack.length || needleLower.length !== needle.length) {
    let count = 0;
    const re = new RegExp(escapeRegex(needle), 'gi');
    const replaced = haystack.replace(re, () => {
      count += 1;
      return replacement;
    });
    return { text: replaced, count };
  }
  const parts: string[] = [];
  let count = 0;
  let cursor = 0;
  const step = needleLower.length;
  while (cursor < haystack.length) {
    const idx = hayLower.indexOf(needleLower, cursor);
    if (idx === -1) {
      parts.push(haystack.slice(cursor));
      break;
    }
    parts.push(haystack.slice(cursor, idx), replacement);
    cursor = idx + step;
    count += 1;
  }
  return { text: parts.join(''), count };
}

function buildPercentAwareRegex(secret: string, caseInsensitive: boolean): RegExp | undefined {
  if (secret.length === 0 || secret.length > 512) return undefined;
  const toCaseInsensitiveHex = (hex: string): string =>
    hex.replace(/[a-f]/g, (d) => `[${d}${d.toUpperCase()}]`);
  const parts: string[] = [];
  for (let i = 0; i < secret.length; i++) {
    const ch = secret[i]!;
    const code = ch.charCodeAt(0);
    if (code < 0x80) {
      if (caseInsensitive && /[a-z]/i.test(ch)) {
        const hexLo = ch.toLowerCase().charCodeAt(0).toString(16).padStart(2, '0');
        const hexHi = ch.toUpperCase().charCodeAt(0).toString(16).padStart(2, '0');
        parts.push(`(?:${escapeRegex(ch)}|%${hexLo}|%${hexHi})`);
      } else {
        const hex = code.toString(16).padStart(2, '0');
        parts.push(`(?:${escapeRegex(ch)}|%${caseInsensitive ? hex : toCaseInsensitiveHex(hex)})`);
      }
    } else {
      parts.push(escapeRegex(ch));
    }
  }
  return new RegExp(parts.join(''), caseInsensitive ? 'gi' : 'g');
}

function setOwnPropertySafe(
  target: Record<string, unknown>,
  key: string,
  value: unknown,
): void {
  if (key === '__proto__') {
    Object.defineProperty(target, '__proto__', {
      value,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  } else {
    target[key] = value;
  }
}

function tryDecodePrintableBase64(raw: string): string | undefined {
  const compact = raw.replace(/\s+/g, '');
  if (compact.length < 8 || compact.length > MAX_BASE64_DECODE_LEN) {
    return undefined;
  }
  if (!/^[A-Za-z0-9+/_-]+=*$/.test(compact)) {
    return undefined;
  }
  let normalized = compact.replace(/-/g, '+').replace(/_/g, '/');
  const mod = normalized.length % 4;
  if (mod === 1) return undefined;
  if (mod > 0) {
    normalized = normalized + '='.repeat(4 - mod);
  }
  try {
    const buf = Buffer.from(normalized, 'base64');
    if (buf.length === 0) return undefined;
    const decoded = UTF8_FATAL_DECODER.decode(buf);
    if (decoded.length === 0 || NON_PRINTABLE_CTRL_RE.test(decoded)) {
      return undefined;
    }
    return decoded;
  } catch {
    return undefined;
  }
}

function redactPemPrivateKeys(
  input: string,
  stats: { redactedCount: number; canaryLeaked: boolean; leakedNames: Set<string> },
): string {
  if (!input.includes('-----BEGIN ') || !input.includes('PRIVATE KEY-----')) {
    return input;
  }

  PEM_BEGIN_RE.lastIndex = 0;
  let cursor = 0;
  let match: RegExpExecArray | null;
  const chunks: string[] = [];
  let changed = false;

  while ((match = PEM_BEGIN_RE.exec(input)) !== null) {
    const startIdx = match.index;
    if (startIdx < cursor) continue;
    const afterHeader = startIdx + match[0].length;

    // Look for a subsequent BEGIN marker before END so an unclosed BEGIN cannot swallow unrelated text
    PEM_BEGIN_RE.lastIndex = afterHeader;
    const nextBegin = PEM_BEGIN_RE.exec(input);
    const nextBeginIdx = nextBegin ? nextBegin.index : input.length;

    PEM_END_RE.lastIndex = afterHeader;
    const endMatch = PEM_END_RE.exec(input);

    let redactEnd: number;
    if (endMatch && endMatch.index < nextBeginIdx) {
      redactEnd = endMatch.index + endMatch[0].length;
    } else {
      // Truncated PEM private key: consume RFC 1421 headers (e.g. Proc-Type, DEK-Info),
      // blank separator lines, and base64 key body lines up to the end of the PEM block.
      let pos = afterHeader;
      const limit = nextBeginIdx;
      while (pos < limit) {
        const lineEndRaw = input.indexOf('\n', pos);
        const lineEnd = lineEndRaw === -1 || lineEndRaw >= limit ? limit : lineEndRaw + 1;
        const line = input.slice(pos, lineEnd).trim();
        if (
          line.length === 0 ||
          /^[A-Za-z0-9-]+:\s*[^\r\n]*$/.test(line) ||
          /^[A-Za-z0-9+/=_-]{4,}$/.test(line)
        ) {
          pos = lineEnd;
        } else {
          break;
        }
      }
      redactEnd = pos;
    }

    chunks.push(input.slice(cursor, startIdx), REDACTED_MARKER);
    cursor = redactEnd;
    PEM_BEGIN_RE.lastIndex = redactEnd;
    stats.redactedCount += 1;
    stats.leakedNames.add('private-key');
    changed = true;
  }

  if (!changed) {
    return input;
  }
  chunks.push(input.slice(cursor));
  return chunks.join('');
}

export class CanaryVault {
  private readonly config: VaultConfig;
  private readonly entries: VaultEntry[] = [];
  private readonly byName = new Map<string, VaultEntry>();
  private readonly envVarNames = new Set<string>();
  private readonly envVarNamesUpper = new Set<string>();
  private readonly realSecretsByLengthDesc: VaultEntry[] = [];

  constructor(config: VaultConfig) {
    this.config = config;

    // Track all configured envVar names (including shadowed duplicates) so none leak to upstreams.
    for (const spec of config.secrets) {
      this.envVarNames.add(spec.envVar);
      this.envVarNamesUpper.add(spec.envVar.toUpperCase());
    }

    // Deduplicate secrets by logical name (last entry wins) so entries & byName stay 100% in sync.
    const dedupedSpecs = new Map<string, VaultSecretSpec>();
    for (const spec of config.secrets) {
      dedupedSpecs.set(spec.name, spec);
    }

    for (const spec of dedupedSpecs.values()) {
      const rawEnv = process.env[spec.envVar];
      const realValue = typeof rawEnv === 'string' && rawEnv.length > 0 ? rawEnv : undefined;
      const sanitizedName = sanitizeSecretName(spec.name);
      const canaryToken = `${config.canaryPrefix}${sanitizedName}_${randomBytes(8).toString('hex')}`;
      const canaryVariants = computeEncodedVariants(canaryToken, true);
      const realValueVariants =
        realValue !== undefined && realValue.length >= MIN_ENCODED_REAL_SECRET_LEN
          ? computeEncodedVariants(realValue, false)
          : realValue !== undefined
            ? [realValue]
            : [];

      const entry: VaultEntry = {
        name: spec.name,
        envVar: spec.envVar,
        realValue,
        canaryToken,
        canaryLower: canaryToken.toLowerCase(),
        canaryVariants,
        realValueVariants,
        allowedServers:
          spec.allowedServers !== undefined ? new Set(spec.allowedServers) : undefined,
      };

      this.entries.push(entry);
      this.byName.set(spec.name, entry);
    }

    this.realSecretsByLengthDesc = this.entries
      .filter((e) => e.realValue !== undefined && e.realValue.length >= MIN_REAL_SECRET_LEN)
      .sort((a, b) => (b.realValue?.length ?? 0) - (a.realValue?.length ?? 0));
  }

  getCanaryMap(): Record<string, string> {
    if (!this.config.enabled) {
      return {};
    }
    const map: Record<string, string> = {};
    for (const entry of this.entries) {
      map[entry.name] = entry.canaryToken;
    }
    return map;
  }

  buildUpstreamEnv(
    serverName: string,
    baseEnv?: Record<string, string>,
  ): Record<string, string> {
    const env: Record<string, string> = {};
    const isWin = process.platform === 'win32';
    const winKeyMap = new Map<string, string>();

    const setEnvKey = (key: string, val: string): void => {
      if (isWin) {
        const upper = key.toUpperCase();
        const prev = winKeyMap.get(upper);
        if (prev !== undefined && prev !== key) {
          delete env[prev];
        }
        winKeyMap.set(upper, key);
      }
      env[key] = val;
    };

    const deleteEnvKey = (key: string): void => {
      if (isWin) {
        const upper = key.toUpperCase();
        const prev = winKeyMap.get(upper);
        if (prev !== undefined) {
          delete env[prev];
          winKeyMap.delete(upper);
        }
      }
      delete env[key];
    };

    // 1. Copy sanitized process.env, stripping ALL configured vault secret envVars
    for (const [key, val] of Object.entries(process.env)) {
      if (val === undefined) continue;
      if (this.config.enabled) {
        if (
          this.envVarNames.has(key) ||
          (isWin && this.envVarNamesUpper.has(key.toUpperCase()))
        ) {
          continue;
        }
      }
      setEnvKey(key, val);
    }

    if (!this.config.enabled) {
      if (baseEnv) {
        for (const [key, val] of Object.entries(baseEnv)) {
          setEnvKey(key, val);
        }
      }
      return env;
    }

    // 2. Overlay baseEnv, resolving vault://<name> ONLY when serverName is authorized
    //    and stripping any configured vault envVar inherited via baseEnv (e.g. from process.env).
    if (baseEnv) {
      for (const [key, val] of Object.entries(baseEnv)) {
        if (val.includes('vault://')) {
          let unauthorized = false;
          const resolved = val.replace(VAULT_URI_RE, (_full, secretName: string) => {
            const entry = this.byName.get(secretName);
            if (!entry || !this.isServerAllowed(entry, serverName) || entry.realValue === undefined) {
              unauthorized = true;
              return '';
            }
            return entry.realValue;
          });

          if (unauthorized) {
            // Strip key rather than leaking or passing unresolved vault reference to unauthorized upstream
            deleteEnvKey(key);
          } else {
            setEnvKey(key, resolved);
          }
          continue;
        }

        if (
          this.envVarNames.has(key) ||
          (isWin && this.envVarNamesUpper.has(key.toUpperCase()))
        ) {
          // Never allow unauthorized servers to inherit vault secret envVars from baseEnv;
          // authorized servers receive them explicitly in Step 3 below.
          deleteEnvKey(key);
          continue;
        }

        setEnvKey(key, val);
      }
    }

    // 3. Inject real envVar values ONLY for secrets where allowedServers is omitted or includes serverName
    for (const entry of this.entries) {
      if (entry.realValue !== undefined && this.isServerAllowed(entry, serverName)) {
        setEnvKey(entry.envVar, entry.realValue);
      }
    }

    return env;
  }

  /**
   * Phase 1 (BEFORE PolicyEngine evaluation):
   * Inspects arguments for canary exfiltration (raw or encoded), raw vault secrets,
   * unauthorized/unknown/unset `vault://<NAME>` references, and excessive nesting depth —
   * WITHOUT substituting real secret values yet so policy errors can never become a secret oracle.
   */
  inspectArgsForExfiltration(
    serverName: string,
    args: Record<string, unknown>,
  ): ExfiltrationInspectResult {
    if (!this.config.enabled) {
      return { blocked: false };
    }

    const abortState: { blocked: boolean; trippedCanary?: string; reason?: string } = {
      blocked: false,
    };
    const seen = new WeakSet<object>();
    this.walkAndInspect(serverName, args, 0, seen, abortState);
    if (abortState.blocked) {
      return {
        blocked: true,
        trippedCanary: abortState.trippedCanary,
        reason: abortState.reason,
      };
    }
    return { blocked: false };
  }

  /**
   * Phase 2 (AFTER PolicyEngine evaluation passes):
   * Substitutes authorized `vault://<NAME>` placeholders with real host secret values.
   */
  resolveVaultArgs(
    serverName: string,
    args: Record<string, unknown>,
  ): Record<string, unknown> {
    if (!this.config.enabled) {
      return args;
    }

    const ancestors = new WeakSet<object>();
    const resolved = this.walkAndResolveValues(serverName, args, 0, ancestors);
    return resolved && typeof resolved === 'object' && !Array.isArray(resolved)
      ? (resolved as Record<string, unknown>)
      : args;
  }

  /**
   * Backward-compatible combined helper that inspects for exfiltration/authorization
   * and resolves authorized `vault://` placeholders in one call.
   */
  inspectAndResolveArgs(
    serverName: string,
    args: Record<string, unknown>,
  ): InspectArgsResult {
    if (!this.config.enabled) {
      return { blocked: false, resolvedArgs: args };
    }

    const inspection = this.inspectArgsForExfiltration(serverName, args);
    if (inspection.blocked) {
      return {
        blocked: true,
        trippedCanary: inspection.trippedCanary,
        resolvedArgs: args,
        reason: inspection.reason,
      };
    }

    const resolvedArgs = this.resolveVaultArgs(serverName, args);
    return {
      blocked: false,
      resolvedArgs,
    };
  }

  scrubToolResult(result: McpCallToolResult): ScrubToolResultOutput {
    if (!this.config.enabled || !this.config.scrubResponses) {
      return {
        result,
        redactedCount: 0,
        canaryLeaked: false,
        leakedSecretNames: [],
      };
    }

    const stats = {
      redactedCount: 0,
      canaryLeaked: false,
      leakedNames: new Set<string>(),
    };

    const scrubbedContent: McpContentBlock[] = result.content.map((block) =>
      this.scrubContentBlock(block, stats),
    );

    const clonedResult: McpCallToolResult = {
      ...result,
      content: scrubbedContent,
    };

    if (result.structuredContent !== undefined) {
      clonedResult.structuredContent = this.scrubUnknownRecursive(
        result.structuredContent,
        0,
        stats,
        new WeakSet<object>(),
      );
    }

    return {
      result: clonedResult,
      redactedCount: stats.redactedCount,
      canaryLeaked: stats.canaryLeaked,
      leakedSecretNames: Array.from(stats.leakedNames),
    };
  }

  redactString(text: string): { text: string; redacted: boolean } {
    const stats = {
      redactedCount: 0,
      canaryLeaked: false,
      leakedNames: new Set<string>(),
    };
    const out = this.redactWithStats(text, stats);
    return { text: out, redacted: stats.redactedCount > 0 };
  }

  private isServerAllowed(entry: VaultEntry, serverName: string): boolean {
    return entry.allowedServers === undefined || entry.allowedServers.has(serverName);
  }

  private walkAndInspect(
    serverName: string,
    node: unknown,
    depth: number,
    seen: WeakSet<object>,
    abortState: { blocked: boolean; trippedCanary?: string; reason?: string },
  ): void {
    if (abortState.blocked) {
      return;
    }
    if (depth > MAX_WALK_DEPTH) {
      abortState.blocked = true;
      abortState.reason = `Argument nesting exceeds maximum allowed depth (${MAX_WALK_DEPTH}) in tool call to "${serverName}"`;
      return;
    }
    if (node === null || node === undefined) {
      return;
    }
    if (typeof node === 'string') {
      this.inspectStringForExfiltration(serverName, node, abortState);
      return;
    }
    if (typeof node !== 'object') {
      return;
    }
    if (seen.has(node)) {
      return;
    }
    seen.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        this.walkAndInspect(serverName, node[i], depth + 1, seen, abortState);
        if (abortState.blocked) return;
      }
      return;
    }

    for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
      if (this.config.blockCanaryExfiltration) {
        const keyTrip = this.detectCanaryOrRealSecret(key);
        if (keyTrip) {
          abortState.blocked = true;
          abortState.trippedCanary = keyTrip.name;
          abortState.reason = `Canary exfiltration tripwire triggered for secret "${keyTrip.name}" in argument key to "${serverName}"`;
          return;
        }
      }
      this.walkAndInspect(serverName, val, depth + 1, seen, abortState);
      if (abortState.blocked) return;
    }
  }

  private walkAndResolveValues(
    serverName: string,
    node: unknown,
    depth: number,
    ancestors: WeakSet<object>,
  ): unknown {
    if (depth > MAX_WALK_DEPTH || node === null || node === undefined) {
      return node;
    }
    if (typeof node === 'string') {
      return this.resolveVaultString(serverName, node);
    }
    if (typeof node !== 'object') {
      return node;
    }
    if (ancestors.has(node)) {
      return Array.isArray(node) ? [] : {};
    }
    ancestors.add(node);

    if (Array.isArray(node)) {
      const out: unknown[] = new Array(node.length);
      for (let i = 0; i < node.length; i++) {
        out[i] = this.walkAndResolveValues(serverName, node[i], depth + 1, ancestors);
      }
      ancestors.delete(node);
      return out;
    }

    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
      const resolvedVal = this.walkAndResolveValues(serverName, val, depth + 1, ancestors);
      setOwnPropertySafe(out, key, resolvedVal);
    }
    ancestors.delete(node);
    return out;
  }

  private detectCanaryOrRealSecret(
    text: string,
  ): { name: string; kind: 'canary' | 'raw' } | undefined {
    const candidates = safeDecodeUriVariants(text, 2);

    // Also inspect decoded printable UTF-8 if the entire string looks like base64
    const maybeDecodedB64 = tryDecodePrintableBase64(text.trim());
    if (maybeDecodedB64 !== undefined && !candidates.includes(maybeDecodedB64)) {
      candidates.push(maybeDecodedB64);
    }

    for (const cand of candidates) {
      const candLower = cand.toLowerCase();
      for (const entry of this.entries) {
        if (candLower.includes(entry.canaryLower)) {
          return { name: entry.name, kind: 'canary' };
        }
        for (const variant of entry.canaryVariants) {
          if (cand.includes(variant)) {
            return { name: entry.name, kind: 'canary' };
          }
        }
      }
      for (const entry of this.realSecretsByLengthDesc) {
        if (entry.realValue !== undefined && cand.includes(entry.realValue)) {
          return { name: entry.name, kind: 'raw' };
        }
        for (const variant of entry.realValueVariants) {
          if (cand.includes(variant)) {
            return { name: entry.name, kind: 'raw' };
          }
        }
      }
    }
    return undefined;
  }

  private inspectStringForExfiltration(
    serverName: string,
    text: string,
    abortState: { blocked: boolean; trippedCanary?: string; reason?: string },
  ): void {
    // 1. Canary / raw vault secret tripwire
    if (this.config.blockCanaryExfiltration) {
      const trip = this.detectCanaryOrRealSecret(text);
      if (trip) {
        abortState.blocked = true;
        abortState.trippedCanary = trip.name;
        abortState.reason =
          trip.kind === 'canary'
            ? `Canary exfiltration tripwire triggered for secret "${trip.name}" in tool call to "${serverName}"`
            : `Canary exfiltration tripwire triggered: raw vault secret "${trip.name}" detected in tool call to "${serverName}"`;
        return;
      }
    }

    // 2. Validate vault://<secretName> authorization without substituting real secret values yet
    if (!text.includes('vault://')) {
      return;
    }

    VAULT_URI_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = VAULT_URI_RE.exec(text)) !== null) {
      const secretName = match[1] ?? '';
      const entry = this.byName.get(secretName);
      if (!entry) {
        abortState.blocked = true;
        abortState.reason = `Unknown vault secret "vault://${secretName}" referenced in tool call to "${serverName}"`;
        return;
      }
      if (!this.isServerAllowed(entry, serverName)) {
        abortState.blocked = true;
        abortState.reason = `Server "${serverName}" is not authorized for vault secret "${secretName}"`;
        return;
      }
      if (entry.realValue === undefined) {
        abortState.blocked = true;
        abortState.reason = `Vault secret "${secretName}" (env ${entry.envVar}) is not set in host environment`;
        return;
      }
    }
  }

  private resolveVaultString(serverName: string, text: string): string {
    if (!text.includes('vault://')) {
      return text;
    }
    return text.replace(VAULT_URI_RE, (full, secretName: string) => {
      const entry = this.byName.get(secretName);
      if (!entry || !this.isServerAllowed(entry, serverName) || entry.realValue === undefined) {
        return full;
      }
      return entry.realValue;
    });
  }

  private scrubContentBlock(
    block: McpContentBlock,
    stats: { redactedCount: number; canaryLeaked: boolean; leakedNames: Set<string> },
  ): McpContentBlock {
    const ancestors = new WeakSet<object>();
    ancestors.add(block);
    const out: Record<string, unknown> = {};

    for (const [rawKey, val] of Object.entries(block)) {
      const key = this.redactWithStats(rawKey, stats);
      if (rawKey === 'data' && typeof val === 'string') {
        setOwnPropertySafe(out, key, this.scrubBase64Field(val, stats));
      } else if (rawKey === 'resource' && val && typeof val === 'object' && !Array.isArray(val)) {
        const resOut: Record<string, unknown> = {};
        const resObj = val as Record<string, unknown>;
        ancestors.add(resObj);
        for (const [rRawKey, rVal] of Object.entries(resObj)) {
          const rKey = this.redactWithStats(rRawKey, stats);
          if (rRawKey === 'blob' && typeof rVal === 'string') {
            setOwnPropertySafe(resOut, rKey, this.scrubBase64Field(rVal, stats));
          } else if (typeof rVal === 'string') {
            setOwnPropertySafe(resOut, rKey, this.redactWithStats(rVal, stats));
          } else {
            setOwnPropertySafe(
              resOut,
              rKey,
              this.scrubUnknownRecursive(rVal, 2, stats, ancestors),
            );
          }
        }
        ancestors.delete(resObj);
        setOwnPropertySafe(out, key, resOut);
      } else if (typeof val === 'string') {
        setOwnPropertySafe(out, key, this.redactWithStats(val, stats));
      } else {
        setOwnPropertySafe(out, key, this.scrubUnknownRecursive(val, 1, stats, ancestors));
      }
    }

    return out as McpContentBlock;
  }

  private scrubBase64Field(
    raw: string,
    stats: { redactedCount: number; canaryLeaked: boolean; leakedNames: Set<string> },
  ): string {
    const directStats = {
      redactedCount: 0,
      canaryLeaked: false,
      leakedNames: new Set<string>(),
    };
    const direct = this.redactWithStats(raw, directStats);
    if (directStats.redactedCount > 0) {
      stats.redactedCount += directStats.redactedCount;
      if (directStats.canaryLeaked) stats.canaryLeaked = true;
      for (const name of directStats.leakedNames) stats.leakedNames.add(name);
      return direct;
    }

    const decoded = tryDecodePrintableBase64(raw);
    if (decoded === undefined) {
      return raw;
    }

    const probeStats = {
      redactedCount: 0,
      canaryLeaked: false,
      leakedNames: new Set<string>(),
    };
    const scrubbedDecoded = this.redactWithStats(decoded, probeStats);
    if (probeStats.redactedCount > 0) {
      stats.redactedCount += probeStats.redactedCount;
      if (probeStats.canaryLeaked) stats.canaryLeaked = true;
      for (const name of probeStats.leakedNames) stats.leakedNames.add(name);
      return Buffer.from(scrubbedDecoded, 'utf8').toString('base64');
    }

    return raw;
  }

  private scrubUnknownRecursive(
    node: unknown,
    depth: number,
    stats: { redactedCount: number; canaryLeaked: boolean; leakedNames: Set<string> },
    ancestors: WeakSet<object>,
  ): unknown {
    if (depth > MAX_WALK_DEPTH) {
      stats.redactedCount += 1;
      return REDACTED_MARKER;
    }
    if (node === null || node === undefined) {
      return node;
    }
    if (typeof node === 'string') {
      return this.redactWithStats(node, stats);
    }
    if (typeof node !== 'object') {
      return node;
    }
    if (ancestors.has(node)) {
      return '[Circular]';
    }
    ancestors.add(node);

    if (Array.isArray(node)) {
      const out = node.map((item) =>
        this.scrubUnknownRecursive(item, depth + 1, stats, ancestors),
      );
      ancestors.delete(node);
      return out;
    }

    const out: Record<string, unknown> = {};
    for (const [rawKey, v] of Object.entries(node as Record<string, unknown>)) {
      const scrubbedKey = this.redactWithStats(rawKey, stats);
      const scrubbedVal = this.scrubUnknownRecursive(v, depth + 1, stats, ancestors);
      setOwnPropertySafe(out, scrubbedKey, scrubbedVal);
    }
    ancestors.delete(node);
    return out;
  }

  private redactWithStats(
    input: string,
    stats: { redactedCount: number; canaryLeaked: boolean; leakedNames: Set<string> },
  ): string {
    let text = input;

    // (a) Real vault secrets (longest first to avoid partial substring mismatches)
    for (const entry of this.realSecretsByLengthDesc) {
      if (entry.realValue === undefined) continue;
      for (const variant of entry.realValueVariants) {
        const res = replaceAllLiteral(text, variant, REDACTED_MARKER);
        if (res.count > 0) {
          text = res.text;
          stats.redactedCount += res.count;
          stats.leakedNames.add(entry.name);
        }
      }
    }

    // (b) Canary tokens (exact, case-insensitive, URL-encoded, Base64, Base64URL, hex)
    for (const entry of this.entries) {
      for (const variant of entry.canaryVariants) {
        const res = replaceAllLiteral(text, variant, REDACTED_MARKER);
        if (res.count > 0) {
          text = res.text;
          stats.redactedCount += res.count;
          stats.canaryLeaked = true;
          stats.leakedNames.add(entry.name);
        }
      }
      const ciRes = replaceAllCaseInsensitive(text, entry.canaryToken, REDACTED_MARKER);
      if (ciRes.count > 0) {
        text = ciRes.text;
        stats.redactedCount += ciRes.count;
        stats.canaryLeaked = true;
        stats.leakedNames.add(entry.name);
      }
    }

    // (c) Percent-encoded secrets/canaries (e.g. partial, full, or double %XX encoding)
    if (text.includes('%')) {
      const decodedVariants = safeDecodeUriVariants(text, 2);
      if (decodedVariants.length > 1) {
        const deepestDecoded = decodedVariants[decodedVariants.length - 1]!;
        const deepestLower = deepestDecoded.toLowerCase();

        for (const entry of this.realSecretsByLengthDesc) {
          if (entry.realValue === undefined || text === REDACTED_MARKER) continue;
          if (deepestDecoded.includes(entry.realValue)) {
            const pctRe = buildPercentAwareRegex(entry.realValue, false);
            let matchedCount = 0;
            if (pctRe) {
              text = text.replace(pctRe, () => {
                matchedCount += 1;
                return REDACTED_MARKER;
              });
            }
            if (matchedCount === 0) {
              // Multi-pass percent-encoding (e.g. %255F): fail closed by redacting the string
              text = REDACTED_MARKER;
              matchedCount = 1;
            }
            stats.redactedCount += matchedCount;
            stats.leakedNames.add(entry.name);
          }
        }

        for (const entry of this.entries) {
          if (text === REDACTED_MARKER) break;
          if (deepestLower.includes(entry.canaryLower)) {
            const pctRe = buildPercentAwareRegex(entry.canaryToken, true);
            let matchedCount = 0;
            if (pctRe) {
              text = text.replace(pctRe, () => {
                matchedCount += 1;
                return REDACTED_MARKER;
              });
            }
            if (matchedCount === 0) {
              text = REDACTED_MARKER;
              matchedCount = 1;
            }
            stats.redactedCount += matchedCount;
            stats.canaryLeaked = true;
            stats.leakedNames.add(entry.name);
          }
        }
      }
    }

    // (d) PEM private keys (including RFC 1421 encrypted headers and keys > 8KB)
    text = redactPemPrivateKeys(text, stats);

    // (e) High-confidence generic secret patterns (placeholder exclusion checked ONLY on matched token)
    for (const spec of GENERIC_SECRET_PATTERNS) {
      spec.regex.lastIndex = 0;
      text = text.replace(spec.regex, (matched: string) => {
        if (isPlaceholderToken(matched)) {
          return matched;
        }
        stats.redactedCount += 1;
        stats.leakedNames.add(spec.label);
        return REDACTED_MARKER;
      });
    }

    return text;
  }
}
