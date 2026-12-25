import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import type {
  JsonRpcId,
  JsonRpcRequest,
  McpCallToolResult,
  McpContentBlock,
  McpToolDefinition,
} from '../types.js';
import { VERSION } from '../version.js';
import {
  JSON_RPC_ERRORS,
  SUPPORTED_PROTOCOL_VERSIONS,
  isJsonRpcId,
  makeErrorResponse,
  makeResultResponse,
  parseNdjsonLine,
  serializeMessage,
} from './protocol.js';

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_LINE_BYTES = 10 * 1024 * 1024; // 10 MiB
const MAX_STDERR_LINE_BYTES = 1 * 1024 * 1024; // 1 MiB
const MAX_TOOL_LIST_PAGES = 20;
const MAX_CMD_SHIM_BYTES = 64 * 1024;
const UNSAFE_SHIM_PATH_RE = /[%!"<>|&;\0]/;

export class JsonRpcClientError extends Error {
  public readonly code: number;
  public readonly data?: unknown;

  constructor(code: number, message: string, data?: unknown) {
    super(message);
    this.name = 'JsonRpcClientError';
    this.code = code;
    this.data = data;
  }
}

export interface UpstreamClientOptions {
  name: string;
  command: string;
  args: string[];
  env?: Record<string, string>;
  cwd?: string;
  requestTimeoutMs?: number;
  maxLineBytes?: number;
  onStderr?: (line: string) => void;
  onProtocolNoise?: (line: string) => void;
  onNotification?: (method: string, params?: Record<string, unknown>) => void;
  onExit?: (code: number | null, signal: NodeJS.Signals | null) => void;
}

interface PendingRequest {
  method: string;
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function findWindowsCmdFile(command: string, baseCwd: string): string | null {
  const hasSep = command.includes('\\') || command.includes('/');
  const lower = command.toLowerCase();

  if (lower.endsWith('.cmd')) {
    if (hasSep) {
      const resolved = resolve(baseCwd, command);
      return existsSync(resolved) ? resolved : null;
    }
    const localCandidate = resolve(baseCwd, command);
    if (existsSync(localCandidate)) return localCandidate;
    const pathDirs = (process.env['PATH'] ?? process.env['Path'] ?? '').split(';');
    for (const rawDir of pathDirs) {
      const dir = rawDir.trim().replace(/^"|"$/g, '');
      if (!dir) continue;
      const candidate = join(dir, command);
      if (existsSync(candidate)) return candidate;
    }
    return null;
  }

  // Preserve explicit non-.cmd extensions (.exe, .com, .bat, .js, etc.)
  if (/\.[a-z0-9]+$/i.test(lower)) {
    return null;
  }

  if (hasSep) {
    const exeCandidate = resolve(baseCwd, `${command}.exe`);
    if (existsSync(exeCandidate)) return null;
    const cmdCandidate = resolve(baseCwd, `${command}.cmd`);
    return existsSync(cmdCandidate) ? cmdCandidate : null;
  }

  const pathDirs = (process.env['PATH'] ?? process.env['Path'] ?? '').split(';');
  for (const rawDir of pathDirs) {
    const dir = rawDir.trim().replace(/^"|"$/g, '');
    if (!dir) continue;
    if (existsSync(join(dir, `${command}.exe`)) || existsSync(join(dir, `${command}.com`))) {
      return null;
    }
    const candidate = join(dir, `${command}.cmd`);
    if (existsSync(candidate)) return candidate;
  }

  return null;
}

function extractNodeScriptFromCmdShim(cmdPath: string): string | null {
  try {
    const stat = statSync(cmdPath);
    if (!stat.isFile() || stat.size === 0 || stat.size > MAX_CMD_SHIM_BYTES) {
      return null;
    }

    const content = readFileSync(cmdPath, 'utf8');
    // Only rewrite shims that actually invoke Node
    if (
      !/(?:_prog\s*=\s*(?:"?%dp0%[\\/]node\.exe"?|node)|"%_prog%"|\bnode(?:\.exe)?\b)/i.test(content)
    ) {
      return null;
    }

    let relPath: string | undefined;
    // Pattern 1: Standard npm/yarn/pnpm cmd-shim invoking "%_prog%" or node with "%dp0%\..." %*
    const shimMatch =
      /(?:"%_prog%"|\bnode(?:\.exe)?"?)\s+"(?:%dp0%|%~dp0)[\\/]?([^"\r\n]+)"\s+%\*/i.exec(content);
    if (shimMatch?.[1]) {
      relPath = shimMatch[1].trim();
    } else {
      // Pattern 2: Any %dp0%\...\.js/.mjs/.cjs reference inside a Node .cmd shim
      const jsMatch =
        /(?:"(?:%dp0%|%~dp0)[\\/]?([^"\r\n]+?\.(?:m|c)?js)"|(?:%dp0%|%~dp0)[\\/]?([^\s"\r\n]+?\.(?:m|c)?js))/i.exec(
          content,
        );
      relPath = (jsMatch?.[1] ?? jsMatch?.[2])?.trim();
    }

    if (!relPath || UNSAFE_SHIM_PATH_RE.test(relPath)) {
      return null;
    }

    relPath = relPath.replace(/^[\\/]+/, '');
    if (relPath.length === 0) {
      return null;
    }

    const resolvedTarget = resolve(dirname(cmdPath), relPath);
    if (!existsSync(resolvedTarget)) {
      return null;
    }
    const targetStat = statSync(resolvedTarget);
    if (!targetStat.isFile()) {
      return null;
    }

    // If target lacks a .js/.mjs/.cjs extension (e.g. npm bin scripts), verify a Node shebang
    if (!/\.(?:m|c)?js$/i.test(resolvedTarget)) {
      const header = readFileSync(resolvedTarget, 'utf8').slice(0, 128);
      if (!/^#!.*\bnode\b/i.test(header)) {
        return null;
      }
    }

    return resolvedTarget;
  } catch {
    // Expected: unreadable or non-standard .cmd file falls back to spawning original command
    return null;
  }
}

/**
 * Resolves `npm` / `npx` (bare names or full paths) and arbitrary Node `.cmd` shims on Windows
 * to their underlying JS entrypoints so we can invoke them directly via `process.execPath`
 * without EVER passing `shell: true` (avoiding Node 20.12.2+ EINVAL when spawning `.cmd` shims).
 */
function resolveSpawnTarget(
  command: string,
  args: string[],
  cwd?: string,
): { command: string; args: string[] } {
  if (process.platform === 'win32') {
    const base = basename(command).toLowerCase();
    if (base === 'npx' || base === 'npx.cmd' || base === 'npm' || base === 'npm.cmd') {
      const cliName = base.startsWith('npx') ? 'npx-cli.js' : 'npm-cli.js';
      const hasSep = command.includes('\\') || command.includes('/');
      const candidates: string[] = [];
      if (hasSep) {
        candidates.push(join(dirname(command), 'node_modules', 'npm', 'bin', cliName));
      }
      candidates.push(join(dirname(process.execPath), 'node_modules', 'npm', 'bin', cliName));

      for (const candidate of candidates) {
        if (existsSync(candidate)) {
          return {
            command: process.execPath,
            args: [candidate, ...args],
          };
        }
      }
    }

    const cmdPath = findWindowsCmdFile(command, cwd ?? process.cwd());
    if (cmdPath) {
      const scriptTarget = extractNodeScriptFromCmdShim(cmdPath);
      if (scriptTarget) {
        return {
          command: process.execPath,
          args: [scriptTarget, ...args],
        };
      }
    }
  }
  return { command, args };
}

function capturePrefix(chunks: readonly Buffer[], extra: Buffer, maxBytes = 512): string {
  const parts: Buffer[] = [];
  let collected = 0;
  for (const chunk of chunks) {
    if (collected >= maxBytes) break;
    const take = Math.min(chunk.length, maxBytes - collected);
    if (take > 0) {
      parts.push(chunk.subarray(0, take));
      collected += take;
    }
  }
  if (collected < maxBytes && extra.length > 0) {
    const take = Math.min(extra.length, maxBytes - collected);
    if (take > 0) {
      parts.push(extra.subarray(0, take));
    }
  }
  return parts.length > 0 ? Buffer.concat(parts).toString('utf8') : '';
}

/**
 * Extracts a top-level `"id"` property from the leading prefix of an oversized JSON-RPC line
 * so the corresponding pending request can be rejected immediately instead of hanging until timeout.
 */
function extractLeadingJsonRpcId(prefix: string): JsonRpcId | undefined {
  const trimmed = prefix.trimStart();
  if (!trimmed.startsWith('{')) return undefined;

  let i = 0;
  let depth = 0;
  let expectingKey = false;

  const skipWs = (): void => {
    while (i < trimmed.length) {
      const ch = trimmed.charCodeAt(i);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        i += 1;
      } else {
        break;
      }
    }
  };

  const readJsonString = (): string | undefined => {
    if (trimmed[i] !== '"') return undefined;
    const start = i;
    i += 1;
    let escaped = false;
    while (i < trimmed.length) {
      const ch = trimmed[i];
      i += 1;
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        escaped = true;
        continue;
      }
      if (ch === '"') {
        try {
          const parsed: unknown = JSON.parse(trimmed.slice(start, i));
          return typeof parsed === 'string' ? parsed : undefined;
        } catch {
          // Expected: malformed escape in truncated JSON prefix
          return undefined;
        }
      }
    }
    return undefined;
  };

  while (i < trimmed.length) {
    skipWs();
    if (i >= trimmed.length) break;

    const ch = trimmed[i];
    if (ch === '{') {
      depth += 1;
      i += 1;
      if (depth === 1) expectingKey = true;
      continue;
    }
    if (ch === '}') {
      depth -= 1;
      i += 1;
      if (depth <= 0) break;
      continue;
    }
    if (ch === '[') {
      depth += 1;
      i += 1;
      continue;
    }
    if (ch === ']') {
      depth -= 1;
      i += 1;
      continue;
    }
    if (ch === ',') {
      i += 1;
      if (depth === 1) expectingKey = true;
      continue;
    }
    if (ch === '"') {
      const str = readJsonString();
      if (str === undefined) break;
      if (depth === 1 && expectingKey) {
        expectingKey = false;
        skipWs();
        if (trimmed[i] === ':') {
          i += 1;
          skipWs();
          if (str === 'id') {
            const valChar = trimmed[i];
            if (valChar === '"') {
              return readJsonString();
            }
            const numMatch = /^-?\d+(?:\.\d+)?(?=\s*[,}\r\n])/.exec(trimmed.slice(i));
            if (numMatch?.[0] !== undefined) {
              const num = Number(numMatch[0]);
              return Number.isFinite(num) ? num : undefined;
            }
            return undefined;
          }
        }
      }
      continue;
    }
    i += 1;
  }

  return undefined;
}

function normalizeToolDefinition(raw: unknown): McpToolDefinition | null {
  if (!isPlainObject(raw)) return null;
  if (typeof raw['name'] !== 'string' || raw['name'].length === 0) return null;

  const inputSchema = isPlainObject(raw['inputSchema'])
    ? raw['inputSchema']
    : { type: 'object', properties: {} };

  const def: McpToolDefinition = {
    name: raw['name'],
    inputSchema,
  };

  if (typeof raw['title'] === 'string') def.title = raw['title'];
  if (typeof raw['description'] === 'string') def.description = raw['description'];
  if (isPlainObject(raw['outputSchema'])) def.outputSchema = raw['outputSchema'];
  if (isPlainObject(raw['annotations'])) {
    const ann = raw['annotations'];
    def.annotations = {
      ...(typeof ann['title'] === 'string' ? { title: ann['title'] } : {}),
      ...(typeof ann['readOnlyHint'] === 'boolean' ? { readOnlyHint: ann['readOnlyHint'] } : {}),
      ...(typeof ann['destructiveHint'] === 'boolean'
        ? { destructiveHint: ann['destructiveHint'] }
        : {}),
      ...(typeof ann['idempotentHint'] === 'boolean'
        ? { idempotentHint: ann['idempotentHint'] }
        : {}),
      ...(typeof ann['openWorldHint'] === 'boolean'
        ? { openWorldHint: ann['openWorldHint'] }
        : {}),
    };
  }

  return def;
}

function normalizeCallToolResult(raw: unknown): McpCallToolResult {
  if (!isPlainObject(raw)) {
    return {
      content: [{ type: 'text', text: typeof raw === 'string' ? raw : JSON.stringify(raw ?? '') }],
    };
  }

  let content: McpContentBlock[];
  if (Array.isArray(raw['content'])) {
    content = raw['content'].map((block): McpContentBlock => {
      if (isPlainObject(block) && typeof block['type'] === 'string') {
        return block as McpContentBlock;
      }
      return { type: 'text', text: typeof block === 'string' ? block : JSON.stringify(block) };
    });
  } else if (raw['structuredContent'] !== undefined) {
    content = [{ type: 'text', text: JSON.stringify(raw['structuredContent']) }];
  } else {
    content = [{ type: 'text', text: JSON.stringify(raw) }];
  }

  const result: McpCallToolResult = { content };
  if (raw['structuredContent'] !== undefined) {
    result.structuredContent = raw['structuredContent'];
  }
  if (typeof raw['isError'] === 'boolean') {
    result.isError = raw['isError'];
  }
  return result;
}

export class UpstreamStdioClient {
  public readonly name: string;
  private readonly command: string;
  private readonly args: string[];
  private readonly env?: Record<string, string>;
  private readonly cwd?: string;
  private readonly requestTimeoutMs: number;
  private readonly maxLineBytes: number;
  private readonly onStderr?: (line: string) => void;
  private readonly onProtocolNoise?: (line: string) => void;
  private readonly onNotification?: (method: string, params?: Record<string, unknown>) => void;
  private readonly onExit?: (code: number | null, signal: NodeJS.Signals | null) => void;

  private child: ChildProcess | null = null;
  private connected = false;
  private closing = false;
  private exitNotified = false;
  private nextId = 1;
  private readonly pending = new Map<JsonRpcId, PendingRequest>();

  private stdoutChunks: Buffer[] = [];
  private stdoutBufferedBytes = 0;
  private droppingOversizedStdout = false;

  private stderrChunks: Buffer[] = [];
  private stderrBufferedBytes = 0;
  private droppingOversizedStderr = false;

  constructor(options: UpstreamClientOptions) {
    this.name = options.name;
    this.command = options.command;
    this.args = [...options.args];
    this.env = options.env;
    this.cwd = options.cwd;
    this.requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    this.maxLineBytes = options.maxLineBytes ?? DEFAULT_MAX_LINE_BYTES;
    this.onStderr = options.onStderr;
    this.onProtocolNoise = options.onProtocolNoise;
    this.onNotification = options.onNotification;
    this.onExit = options.onExit;
  }

  public isConnected(): boolean {
    return (
      this.connected &&
      this.child !== null &&
      !this.child.killed &&
      this.child.exitCode === null &&
      this.child.signalCode === null
    );
  }

  public async start(): Promise<void> {
    if (this.isConnected()) return;

    this.closing = false;
    this.exitNotified = false;
    this.resetBuffers();

    const target = resolveSpawnTarget(this.command, this.args, this.cwd);

    const child = spawn(target.command, target.args, {
      cwd: this.cwd,
      env: this.env,
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });

    this.child = child;
    // Attach stdio & lifecycle listeners immediately so early output, EPIPE, or fast exits are never lost
    this.attachChildListeners(child);

    await new Promise<void>((resolveSpawn, rejectSpawn) => {
      let settled = false;

      const cleanup = (): void => {
        child.off('spawn', onSpawn);
        child.off('error', onEarlyError);
        child.off('exit', onEarlyExit);
        child.off('close', onEarlyClose);
      };

      const onSpawn = (): void => {
        if (settled) return;
        settled = true;
        cleanup();
        if (this.closing || this.child !== child) {
          rejectSpawn(new Error(`Upstream "${this.name}" closed during startup`));
          return;
        }
        this.connected = true;
        resolveSpawn();
      };

      const onEarlyError = (err: Error): void => {
        if (settled) return;
        settled = true;
        cleanup();
        if (this.child === child) {
          this.connected = false;
          this.child = null;
        }
        rejectSpawn(
          new Error(`Failed to spawn upstream "${this.name}" (${this.command}): ${err.message}`),
        );
      };

      const onEarlyExit = (code: number | null, signal: NodeJS.Signals | null): void => {
        if (settled) return;
        settled = true;
        cleanup();
        if (this.child === child) {
          this.connected = false;
        }
        rejectSpawn(
          new Error(
            `Upstream "${this.name}" exited before spawn completed (code=${code ?? 'null'}, signal=${signal ?? 'null'})`,
          ),
        );
      };

      const onEarlyClose = (code: number | null, signal: NodeJS.Signals | null): void => {
        if (settled) return;
        settled = true;
        cleanup();
        if (this.child === child) {
          this.connected = false;
          this.child = null;
        }
        rejectSpawn(
          new Error(
            `Upstream "${this.name}" closed before spawn completed (code=${code ?? 'null'}, signal=${signal ?? 'null'})`,
          ),
        );
      };

      child.once('spawn', onSpawn);
      child.once('error', onEarlyError);
      child.once('exit', onEarlyExit);
      child.once('close', onEarlyClose);
    });
  }

  public async initialize(
    clientParams?: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const requestedVersion =
      typeof clientParams?.['protocolVersion'] === 'string'
        ? clientParams['protocolVersion']
        : SUPPORTED_PROTOCOL_VERSIONS[0];

    const requestedIdx = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).indexOf(
      requestedVersion,
    );
    const versionsToTry: string[] =
      requestedIdx >= 0
        ? [...SUPPORTED_PROTOCOL_VERSIONS.slice(requestedIdx)]
        : [requestedVersion, ...SUPPORTED_PROTOCOL_VERSIONS];

    const buildParams = (version: string): Record<string, unknown> => ({
      capabilities: {},
      clientInfo: {
        name: 'mcpbunker',
        version: VERSION,
      },
      ...clientParams,
      protocolVersion: version,
    });

    let result: Record<string, unknown> | undefined;
    let lastError: unknown;

    for (let i = 0; i < versionsToTry.length; i++) {
      const version = versionsToTry[i]!;
      try {
        result = await this.request<Record<string, unknown>>('initialize', buildParams(version));
        break;
      } catch (err) {
        // Stateless MCP 2026-07-28 upstreams do not implement `initialize`; fall back to `server/discover`
        if (
          i === 0 &&
          err instanceof JsonRpcClientError &&
          err.code === JSON_RPC_ERRORS.METHOD_NOT_FOUND
        ) {
          const discovered = await this.request<Record<string, unknown>>('server/discover', {});
          return isPlainObject(discovered) ? discovered : {};
        }

        lastError = err;
        const isVersionRejection =
          err instanceof JsonRpcClientError &&
          (/version|protocol/i.test(err.message) || err.code === JSON_RPC_ERRORS.INVALID_PARAMS);

        if (!isVersionRejection || i === versionsToTry.length - 1) {
          throw err;
        }
      }
    }

    if (result === undefined) {
      throw lastError instanceof Error
        ? lastError
        : new Error(`Failed to initialize upstream "${this.name}"`);
    }

    this.notify('notifications/initialized');
    return isPlainObject(result) ? result : {};
  }

  public async listTools(): Promise<McpToolDefinition[]> {
    const tools: McpToolDefinition[] = [];
    const seenCursors = new Set<string>();
    let cursor: string | undefined;

    for (let page = 0; page < MAX_TOOL_LIST_PAGES; page++) {
      const params = cursor !== undefined ? { cursor } : undefined;
      const response = await this.request<Record<string, unknown>>('tools/list', params);

      if (isPlainObject(response) && Array.isArray(response['tools'])) {
        for (const rawTool of response['tools']) {
          const normalized = normalizeToolDefinition(rawTool);
          if (normalized) {
            tools.push(normalized);
          }
        }
      }

      const nextCursor =
        isPlainObject(response) && typeof response['nextCursor'] === 'string'
          ? response['nextCursor']
          : undefined;

      if (!nextCursor || nextCursor.length === 0 || seenCursors.has(nextCursor)) {
        break;
      }
      seenCursors.add(nextCursor);
      cursor = nextCursor;
    }

    return tools;
  }

  public async callTool(
    name: string,
    args: Record<string, unknown>,
    options: { timeoutMs?: number; onRequestId?: (id: JsonRpcId) => void } = {},
  ): Promise<McpCallToolResult> {
    const response = await this.request<unknown>(
      'tools/call',
      {
        name,
        arguments: args,
      },
      options.timeoutMs,
      options.onRequestId,
    );
    return normalizeCallToolResult(response);
  }

  /** Tells the upstream server to stop working on a request, and stops waiting for its answer. */
  public cancelRequest(id: JsonRpcId, reason?: string): void {
    const entry = this.pending.get(id);
    if (!entry) return;
    clearTimeout(entry.timer);
    this.pending.delete(id);
    this.notify('notifications/cancelled', {
      requestId: id,
      ...(reason !== undefined ? { reason } : {}),
    });
    entry.reject(new Error(`Request "${entry.method}" to upstream "${this.name}" was cancelled`));
  }

  public async request<T = Record<string, unknown>>(
    method: string,
    params?: Record<string, unknown>,
    timeoutMs?: number,
    onRequestId?: (id: JsonRpcId) => void,
  ): Promise<T> {
    if (!this.isConnected() || !this.child?.stdin) {
      throw new Error(`Upstream "${this.name}" is not connected`);
    }

    const id = this.nextId++;
    const req: JsonRpcRequest =
      params !== undefined
        ? { jsonrpc: '2.0', id, method, params }
        : { jsonrpc: '2.0', id, method };

    const effectiveTimeout = timeoutMs ?? this.requestTimeoutMs;

    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        // The protocol does not allow cancelling `initialize`.
        if (method !== 'initialize') {
          this.notify('notifications/cancelled', { requestId: id, reason: 'Request timed out' });
        }
        reject(
          new Error(
            `Request "${method}" to upstream "${this.name}" timed out after ${effectiveTimeout}ms`,
          ),
        );
      }, effectiveTimeout);

      this.pending.set(id, {
        method,
        resolve: (val) => resolve(val as T),
        reject,
        timer,
      });
      onRequestId?.(id);

      const payload = serializeMessage(req);
      try {
        this.child?.stdin?.write(payload, 'utf8', (writeErr) => {
          if (writeErr) {
            const entry = this.pending.get(id);
            if (entry) {
              clearTimeout(entry.timer);
              this.pending.delete(id);
              entry.reject(
                new Error(`Failed to write "${method}" to upstream "${this.name}": ${writeErr.message}`),
              );
            }
          }
        });
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        const detail = err instanceof Error ? err.message : String(err);
        reject(new Error(`Failed to send "${method}" to upstream "${this.name}": ${detail}`));
      }
    });
  }

  public notify(method: string, params?: Record<string, unknown>): void {
    if (!this.isConnected() || !this.child?.stdin) return;

    const msg: JsonRpcRequest =
      params !== undefined
        ? { jsonrpc: '2.0', method, params }
        : { jsonrpc: '2.0', method };

    try {
      this.child.stdin.write(serializeMessage(msg), 'utf8');
    } catch {
      // Expected: upstream stdin may close concurrently during shutdown
    }
  }

  public async close(): Promise<void> {
    this.closing = true;
    this.connected = false;

    this.rejectAllPending(new Error(`Upstream "${this.name}" closed`));

    const child = this.child;
    this.child = null;
    if (!child) return;

    try {
      child.stdin?.end();
    } catch {
      // Expected: stdin may already be closed or destroyed
    }

    if (child.exitCode !== null || child.signalCode !== null) {
      return;
    }

    await this.terminateProcessTree(child);
  }

  private attachChildListeners(child: ChildProcess): void {
    child.stdout?.on('data', (chunk: Buffer | string) => {
      if (this.child !== child) return;
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      this.consumeStdoutChunk(buf);
    });

    child.stderr?.on('data', (chunk: Buffer | string) => {
      if (this.child !== child) return;
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      this.consumeStderrChunk(buf);
    });

    child.stdin?.on('error', () => {
      if (this.child !== child) return;
      // Expected: EPIPE when upstream exits while a write is flushing
    });

    child.on('error', (err) => {
      if (this.child !== child) return;
      this.connected = false;
      this.rejectAllPending(
        new Error(`Upstream "${this.name}" process error: ${err.message}`),
      );
    });

    child.once('exit', () => {
      if (this.child !== child) return;
      // Mark disconnected immediately so no further requests are sent, but defer flushing
      // remaining stdout buffers and rejecting pending requests until 'close' so final
      // buffered stdout responses are never dropped.
      this.connected = false;
    });

    child.once('close', (code: number | null, signal: NodeJS.Signals | null) => {
      if (this.child !== child) return;
      this.flushRemainingBuffers();
      this.connected = false;
      this.child = null;
      this.rejectAllPending(
        new Error(
          `Upstream "${this.name}" exited (code=${code ?? 'null'}, signal=${signal ?? 'null'})`,
        ),
      );
      if (!this.exitNotified) {
        this.exitNotified = true;
        this.onExit?.(code, signal);
      }
    });
  }

  private resetBuffers(): void {
    this.stdoutChunks = [];
    this.stdoutBufferedBytes = 0;
    this.droppingOversizedStdout = false;
    this.stderrChunks = [];
    this.stderrBufferedBytes = 0;
    this.droppingOversizedStderr = false;
  }

  private consumeStdoutChunk(chunk: Buffer): void {
    let start = 0;
    while (start < chunk.length) {
      const newlineIdx = chunk.indexOf(0x0a, start);
      if (newlineIdx === -1) break;

      const segment = chunk.subarray(start, newlineIdx);
      const totalBytes = this.stdoutBufferedBytes + segment.length;

      if (this.droppingOversizedStdout || totalBytes > this.maxLineBytes) {
        if (!this.droppingOversizedStdout) {
          this.rejectOversizedPendingFromPrefix(capturePrefix(this.stdoutChunks, segment));
        }
        this.quarantineNoise(
          `[mcpbunker] Dropped oversized stdout line (> ${this.maxLineBytes} bytes) from upstream "${this.name}"`,
        );
        this.stdoutChunks = [];
        this.stdoutBufferedBytes = 0;
        this.droppingOversizedStdout = false;
      } else {
        const lineBuf =
          this.stdoutChunks.length > 0
            ? Buffer.concat([...this.stdoutChunks, segment])
            : segment;
        this.stdoutChunks = [];
        this.stdoutBufferedBytes = 0;
        this.handleStdoutLine(lineBuf.toString('utf8'));
      }

      start = newlineIdx + 1;
    }

    if (start < chunk.length) {
      const tail = chunk.subarray(start);
      if (this.droppingOversizedStdout || this.stdoutBufferedBytes + tail.length > this.maxLineBytes) {
        if (!this.droppingOversizedStdout) {
          this.rejectOversizedPendingFromPrefix(capturePrefix(this.stdoutChunks, tail));
          this.droppingOversizedStdout = true;
        }
        this.stdoutChunks = [];
        this.stdoutBufferedBytes = 0;
      } else {
        this.stdoutChunks.push(tail);
        this.stdoutBufferedBytes += tail.length;
      }
    }
  }

  private rejectOversizedPendingFromPrefix(prefix: string): void {
    const rawId = extractLeadingJsonRpcId(prefix);
    if (rawId === undefined) return;

    let matchedKey: JsonRpcId = rawId;
    let pending = this.pending.get(rawId);
    if (!pending && typeof rawId === 'string' && /^\d+$/.test(rawId)) {
      const numericId = Number(rawId);
      pending = this.pending.get(numericId);
      if (pending) matchedKey = numericId;
    }

    if (!pending) return;

    clearTimeout(pending.timer);
    this.pending.delete(matchedKey);
    pending.reject(
      new Error(
        `Upstream "${this.name}" response exceeded maximum line size of ${this.maxLineBytes} bytes`,
      ),
    );
  }

  private consumeStderrChunk(chunk: Buffer): void {
    let start = 0;
    while (start < chunk.length) {
      const newlineIdx = chunk.indexOf(0x0a, start);
      if (newlineIdx === -1) break;

      const segment = chunk.subarray(start, newlineIdx);
      const totalBytes = this.stderrBufferedBytes + segment.length;

      if (this.droppingOversizedStderr || totalBytes > MAX_STDERR_LINE_BYTES) {
        this.stderrChunks = [];
        this.stderrBufferedBytes = 0;
        this.droppingOversizedStderr = false;
      } else {
        const lineBuf =
          this.stderrChunks.length > 0
            ? Buffer.concat([...this.stderrChunks, segment])
            : segment;
        this.stderrChunks = [];
        this.stderrBufferedBytes = 0;
        const line = lineBuf.toString('utf8').replace(/\r$/, '');
        if (line.length > 0) {
          this.onStderr?.(line);
        }
      }

      start = newlineIdx + 1;
    }

    if (start < chunk.length) {
      const tail = chunk.subarray(start);
      if (this.droppingOversizedStderr || this.stderrBufferedBytes + tail.length > MAX_STDERR_LINE_BYTES) {
        this.droppingOversizedStderr = true;
        this.stderrChunks = [];
        this.stderrBufferedBytes = 0;
      } else {
        this.stderrChunks.push(tail);
        this.stderrBufferedBytes += tail.length;
      }
    }
  }

  private flushRemainingBuffers(): void {
    if (!this.droppingOversizedStdout && this.stdoutChunks.length > 0) {
      const line = Buffer.concat(this.stdoutChunks).toString('utf8');
      this.stdoutChunks = [];
      this.stdoutBufferedBytes = 0;
      this.handleStdoutLine(line);
    }
    if (!this.droppingOversizedStderr && this.stderrChunks.length > 0) {
      const line = Buffer.concat(this.stderrChunks).toString('utf8').replace(/\r$/, '');
      this.stderrChunks = [];
      this.stderrBufferedBytes = 0;
      if (line.length > 0) {
        this.onStderr?.(line);
      }
    }
  }

  private handleStdoutLine(rawLine: string): void {
    const cleaned = rawLine.replace(/\r$/, '');
    if (cleaned.trim().length === 0) return;

    const parsed = parseNdjsonLine(cleaned);
    if (!parsed.ok) {
      this.quarantineNoise(cleaned);
      return;
    }

    const msg = parsed.message;
    if (msg['jsonrpc'] !== '2.0') {
      this.quarantineNoise(cleaned);
      return;
    }

    // Response to an outgoing request
    if ('id' in msg && !('method' in msg)) {
      const rawId = msg['id'];
      if (!isJsonRpcId(rawId)) {
        this.quarantineNoise(cleaned);
        return;
      }

      let matchedKey: JsonRpcId = rawId;
      let pending = this.pending.get(rawId);
      if (!pending && typeof rawId === 'string' && /^\d+$/.test(rawId)) {
        const numericId = Number(rawId);
        pending = this.pending.get(numericId);
        if (pending) matchedKey = numericId;
      }

      if (!pending) {
        return;
      }

      clearTimeout(pending.timer);
      this.pending.delete(matchedKey);

      if (isPlainObject(msg['error'])) {
        const errObj = msg['error'];
        const code =
          typeof errObj['code'] === 'number' ? errObj['code'] : JSON_RPC_ERRORS.INTERNAL_ERROR;
        const message =
          typeof errObj['message'] === 'string' ? errObj['message'] : 'Upstream JSON-RPC error';
        pending.reject(new JsonRpcClientError(code, message, errObj['data']));
      } else {
        pending.resolve(msg['result']);
      }
      return;
    }

    // Server-initiated notification or request
    if (typeof msg['method'] === 'string') {
      const method = msg['method'];
      if ('id' in msg && isJsonRpcId(msg['id'])) {
        this.handleServerRequest(msg['id'], method);
      } else {
        this.onNotification?.(method, isPlainObject(msg['params']) ? msg['params'] : undefined);
      }
      return;
    }

    this.quarantineNoise(cleaned);
  }

  private handleServerRequest(id: JsonRpcId, method: string): void {
    if (!this.isConnected() || !this.child?.stdin) return;

    const response =
      method === 'ping'
        ? makeResultResponse(id, {})
        : makeErrorResponse(id, JSON_RPC_ERRORS.METHOD_NOT_FOUND, `Unsupported client method: ${method}`);

    try {
      this.child.stdin.write(serializeMessage(response), 'utf8');
    } catch {
      // Expected: upstream may close stdin before reply flushes
    }
  }

  private quarantineNoise(line: string): void {
    if (this.closing) return;
    if (this.onProtocolNoise) {
      this.onProtocolNoise(line);
      return;
    }
    try {
      process.stderr.write(`[mcpbunker:${this.name}:stdout-noise] ${line}\n`);
    } catch {
      // Expected: stderr write errors must not crash upstream client
    }
  }

  private rejectAllPending(err: Error): void {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      this.pending.delete(id);
      entry.reject(err);
    }
  }

  private async terminateProcessTree(child: ChildProcess): Promise<void> {
    const pid = child.pid;

    if (process.platform === 'win32' && pid !== undefined) {
      await new Promise<void>((resolve) => {
        let settled = false;
        const done = (): void => {
          if (settled) return;
          settled = true;
          clearTimeout(fallbackTimer);
          child.off('exit', done);
          resolve();
        };

        child.once('exit', done);
        const fallbackTimer = setTimeout(() => {
          try {
            child.kill();
          } catch {
            // Expected: process may already have exited
          }
          done();
        }, 3000);

        try {
          const killer = spawn('taskkill', ['/pid', String(pid), '/T', '/F'], {
            stdio: 'ignore',
            windowsHide: true,
          });
          killer.once('error', () => {
            try {
              child.kill();
            } catch {
              // Expected: fallback kill if taskkill is unavailable
            }
          });
          killer.once('exit', () => {
            if (child.exitCode !== null || child.signalCode !== null) {
              done();
            }
          });
        } catch {
          // Expected: fallback kill if spawning taskkill throws synchronously
          try {
            child.kill();
          } catch {
            // Expected: process may already be gone
          }
          done();
        }
      });
      return;
    }

    await new Promise<void>((resolve) => {
      let settled = false;
      const done = (): void => {
        if (settled) return;
        settled = true;
        clearTimeout(killTimer);
        clearTimeout(hardTimer);
        child.off('exit', done);
        resolve();
      };

      child.once('exit', done);

      try {
        child.kill('SIGTERM');
      } catch {
        // Expected: process may already have exited before SIGTERM
        done();
        return;
      }

      const killTimer = setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) {
          try {
            child.kill('SIGKILL');
          } catch {
            // Expected: process may have exited right before SIGKILL
          }
        }
      }, 1500);

      const hardTimer = setTimeout(done, 2500);
    });
  }
}
