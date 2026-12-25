import { resolve } from 'node:path';
import type { Readable, Writable } from 'node:stream';
import { AuditLogger } from '../audit/logger.js';
import { DEFAULT_BUNKER_CONFIG } from '../config.js';
import { CanaryVault } from '../security/canary.js';
import { PolicyEngine } from '../security/policy.js';
import { applyPresets } from '../security/presets.js';
import type {
  BunkerConfig,
  BunkerRuntimeStats,
  JsonRpcId,
  JsonRpcRequest,
  JsonRpcResponse,
  McpCallToolResult,
  McpToolDefinition,
  PolicyConfig,
  UpstreamServerConfig,
} from '../types.js';
import { VERSION } from '../version.js';
import {
  LazySchemaRouter,
  type RegisteredTool,
  type ToolRegistrationInput,
} from './lazy-router.js';
import {
  JSON_RPC_ERRORS,
  SUPPORTED_PROTOCOL_VERSIONS,
  isJsonRpcId,
  makeErrorResponse,
  makeResultResponse,
  makeToolErrorResult,
  negotiateProtocolVersion,
  parseNdjsonLine,
  serializeMessage,
  type SupportedProtocolVersion,
} from './protocol.js';
import { JsonRpcClientError, UpstreamStdioClient } from './stdio-client.js';

const MAX_INPUT_LINE_BYTES = 10 * 1024 * 1024; // 10 MiB
const MAX_IN_FLIGHT = 64;
const STOP_DRAIN_TIMEOUT_MS = 500;
const MAX_SCHEMA_SCRUB_DEPTH = 16;

const LAZY_ROUTER_INSTRUCTIONS =
  'MCPBunker lazy-schema router is active. Use bunker_search_tools to find tools, bunker_describe_tool to inspect inputSchema, and bunker_call_tool to execute them.';

const NETWORK_URI_SCHEME_RE = /^(?:ftp|gopher|dict|ldap|ldaps|ws|wss):\/\//i;
const ANY_URI_SCHEME_RE = /^[a-z][a-z0-9+.-]*:\/\//i;

export interface ProxyServerOptions {
  config: BunkerConfig;
  cwd?: string;
  input?: Readable;
  output?: Writable;
  auditLogger?: AuditLogger;
  version?: string;
}

interface ServerRuntimeState {
  config: UpstreamServerConfig;
  client: UpstreamStdioClient;
  policyConfig: PolicyConfig;
  policyEngine: PolicyEngine;
  staticPolicyEngine: PolicyEngine;
  uriPolicyEngine: PolicyEngine;
  toolCount: number;
  refreshInFlight: boolean;
  refreshQueued: boolean;
}

/** Tools that browse, build or generate often need more than the 30 seconds that a protocol request gets. */
const DEFAULT_TOOL_CALL_TIMEOUT_MS = 300_000;

interface ActiveCall {
  cancelled: boolean;
  cancelReason?: string;
  upstream?: { client: UpstreamStdioClient; requestId: JsonRpcId };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function dedupeStrings(items: readonly string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of items) {
    if (!seen.has(item)) {
      seen.add(item);
      result.push(item);
    }
  }
  return result;
}

function isRecoverableRoutingError(err: unknown): boolean {
  if (err instanceof JsonRpcClientError) {
    if (
      err.code === JSON_RPC_ERRORS.METHOD_NOT_FOUND ||
      err.code === -32002 ||
      /not found|unknown resource|unknown prompt/i.test(err.message)
    ) {
      return true;
    }
  }
  return false;
}

export class McpBunkerProxy {
  private readonly config: BunkerConfig;
  private readonly cwd: string;
  private readonly input: Readable;
  private readonly output: Writable;
  private readonly auditLogger: AuditLogger;
  private readonly version: string;

  private readonly vault: CanaryVault;
  private readonly lazyRouter: LazySchemaRouter;
  private readonly globalPolicyConfig: PolicyConfig;
  private readonly defaultPolicyEngine: PolicyEngine;
  private readonly serverPolicyConfigs = new Map<string, PolicyConfig>();
  private readonly servers = new Map<string, ServerRuntimeState>();
  private readonly resourceServerMap = new Map<string, string>();
  private readonly promptServerMap = new Map<string, string>();

  private readonly startedAt: string;
  private negotiatedProtocolVersion: SupportedProtocolVersion = SUPPORTED_PROTOCOL_VERSIONS[0];
  private started = false;
  private stopping = false;
  private inputAttached = false;
  private inputPaused = false;

  private totalCalls = 0;
  private allowedCalls = 0;
  private blockedCalls = 0;
  private canaryTrips = 0;
  private redactedResponses = 0;
  private rugPullAlerts = 0;

  private inputChunks: Buffer[] = [];
  private inputBufferedBytes = 0;
  private droppingOversizedInput = false;
  private readonly inFlightHandlers = new Set<Promise<void>>();
  /** Running tool calls by the id that the client gave them; upstream servers know them by another id. */
  private readonly activeCalls = new Map<JsonRpcId, ActiveCall>();

  private readonly onInputData = (chunk: Buffer | string): void => {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
    this.consumeInputChunk(buf);
  };

  private readonly onInputEnd = (): void => {
    if (!this.droppingOversizedInput && this.inputChunks.length > 0) {
      const line = Buffer.concat(this.inputChunks).toString('utf8');
      this.inputChunks = [];
      this.inputBufferedBytes = 0;
      this.dispatchInputLine(line);
    }
  };

  private readonly onInputError = (): void => {
    // Expected: input stream may emit error/EPIPE when client disconnects abruptly
  };

  private readonly onOutputError = (): void => {
    // Expected: output stream may emit EPIPE when client closes stdio pipe early
  };

  constructor(options: ProxyServerOptions) {
    this.config = options.config;
    this.cwd = resolve(options.cwd ?? process.cwd());
    this.input = options.input ?? process.stdin;
    this.output = options.output ?? process.stdout;
    this.version = options.version ?? VERSION;
    this.startedAt = new Date().toISOString();

    // Validate duplicate / empty server names upfront before spawning any processes
    const seenServerNames = new Set<string>();
    for (const serverConfig of options.config.servers) {
      if (typeof serverConfig.name !== 'string' || serverConfig.name.trim().length === 0) {
        throw new Error('Upstream server configuration must specify a non-empty name');
      }
      if (seenServerNames.has(serverConfig.name)) {
        throw new Error(`Duplicate upstream server name "${serverConfig.name}" in configuration`);
      }
      seenServerNames.add(serverConfig.name);
    }

    // Validate global AND per-server policy presets upfront
    this.globalPolicyConfig = applyPresets(options.config.policy, options.config.presets);
    for (const serverConfig of options.config.servers) {
      const hasServerSpecificPresets = (serverConfig.presets?.length ?? 0) > 0;
      if (hasServerSpecificPresets) {
        const combinedPresets = dedupeStrings([
          ...options.config.presets,
          ...(serverConfig.presets ?? []),
        ]);
        this.serverPolicyConfigs.set(
          serverConfig.name,
          applyPresets(options.config.policy, combinedPresets),
        );
      } else {
        this.serverPolicyConfigs.set(serverConfig.name, this.globalPolicyConfig);
      }
    }

    if (options.auditLogger) {
      this.auditLogger = options.auditLogger;
    } else {
      const resolvedAuditConfig = options.config.audit.logFile
        ? {
            ...options.config.audit,
            logFile: resolve(this.cwd, options.config.audit.logFile),
          }
        : options.config.audit;
      this.auditLogger = new AuditLogger(resolvedAuditConfig);
    }

    this.defaultPolicyEngine = new PolicyEngine(this.globalPolicyConfig, this.cwd);
    this.vault = new CanaryVault(options.config.vault);
    this.lazyRouter = new LazySchemaRouter(options.config.lazy);
  }

  public getAuditLogger(): AuditLogger {
    return this.auditLogger;
  }

  public getVault(): CanaryVault {
    return this.vault;
  }

  public getLazyRouter(): LazySchemaRouter {
    return this.lazyRouter;
  }

  public getTools(): RegisteredTool[] {
    return this.lazyRouter.getRegisteredTools();
  }

  public getNegotiatedProtocolVersion(): SupportedProtocolVersion {
    return this.negotiatedProtocolVersion;
  }

  public getStats(): BunkerRuntimeStats {
    const serverStatuses = this.config.servers.map((srv) => {
      const runtime = this.servers.get(srv.name);
      return {
        name: srv.name,
        connected: runtime ? runtime.client.isConnected() : false,
        toolCount: runtime ? runtime.toolCount : 0,
      };
    });

    return {
      startedAt: this.startedAt,
      version: this.version,
      servers: serverStatuses,
      totalCalls: this.totalCalls,
      allowedCalls: this.allowedCalls,
      blockedCalls: this.blockedCalls,
      canaryTrips: this.canaryTrips,
      redactedResponses: this.redactedResponses,
      rugPullAlerts: this.rugPullAlerts,
      tokenSavings: this.lazyRouter.getTokenSavings(),
    };
  }

  public async start(): Promise<void> {
    if (this.started) return;
    this.stopping = false;
    this.servers.clear();
    this.resourceServerMap.clear();
    this.promptServerMap.clear();

    try {
      this.auditLogger.record({
        type: 'lifecycle',
        action: 'allow',
        reason: `Starting MCPBunker v${this.version} with ${this.config.servers.length} upstream server(s)`,
      });

      const toolEntries: ToolRegistrationInput[] = [];
      const startupErrors: string[] = [];
      let connectedCount = 0;

      for (const serverConfig of this.config.servers) {
        const hasServerSpecificPresets = (serverConfig.presets?.length ?? 0) > 0;
        const serverPolicyConfig =
          this.serverPolicyConfigs.get(serverConfig.name) ?? this.globalPolicyConfig;
        const serverCwd = serverConfig.cwd ? resolve(this.cwd, serverConfig.cwd) : this.cwd;
        const serverPolicyEngine =
          hasServerSpecificPresets || serverConfig.cwd
            ? new PolicyEngine(serverPolicyConfig, serverCwd)
            : this.defaultPolicyEngine;
        const staticPolicyEngine = new PolicyEngine(
          { ...serverPolicyConfig, maxCallsPerMinute: 0 },
          serverCwd,
        );
        const uriPolicyEngine = new PolicyEngine(
          {
            ...serverPolicyConfig,
            allowTools: [],
            denyTools: [],
            readOnly: false,
            maxCallsPerMinute: 0,
          },
          serverCwd,
        );

        const upstreamEnv = this.vault.buildUpstreamEnv(serverConfig.name, serverConfig.env);

        const client = new UpstreamStdioClient({
          name: serverConfig.name,
          command: serverConfig.command,
          args: serverConfig.args,
          env: upstreamEnv,
          cwd: serverCwd,
          requestTimeoutMs: this.config.requestTimeoutMs,
          onProtocolNoise: (line) => {
            const redactedLine = this.redact(line);
            if (this.output === process.stdout) {
              try {
                process.stderr.write(
                  `[mcpbunker:${serverConfig.name}:stdout-noise] ${redactedLine}\n`,
                );
              } catch {
                // Expected: stderr write errors must not disrupt stdio proxy
              }
            }
            this.auditLogger.record({
              type: 'upstream_error',
              server: serverConfig.name,
              action: 'redact',
              ruleId: 'stdout-noise-quarantine',
              reason: 'Quarantined non-JSON stdout noise from upstream',
              metadata: { preview: redactedLine.slice(0, 200) },
            });
          },
          onStderr: (line) => {
            if (this.output === process.stdout) {
              try {
                const redactedLine = this.redact(line);
                process.stderr.write(`[mcpbunker:${serverConfig.name}] ${redactedLine}\n`);
              } catch {
                // Expected: stderr write errors must not disrupt stdio proxy
              }
            }
          },
          onNotification: (method, params) => {
            if (this.stopping) return;
            if (method === 'notifications/tools/list_changed') {
              this.scheduleToolsRefresh(serverConfig.name);
            } else if (method === 'notifications/resources/list_changed') {
              this.clearServerMapEntries(this.resourceServerMap, serverConfig.name);
              if (this.started) {
                this.writeNotification(method, params);
              }
            } else if (method === 'notifications/prompts/list_changed') {
              this.clearServerMapEntries(this.promptServerMap, serverConfig.name);
              if (this.started) {
                this.writeNotification(method, params);
              }
            }
          },
          onExit: (code, signal) => {
            if (!this.stopping) {
              this.auditLogger.record({
                type: 'upstream_error',
                server: serverConfig.name,
                action: 'deny',
                reason: `Upstream "${serverConfig.name}" disconnected unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'null'})`,
              });
            }
          },
        });

        const runtimeState: ServerRuntimeState = {
          config: serverConfig,
          client,
          policyConfig: serverPolicyConfig,
          policyEngine: serverPolicyEngine,
          staticPolicyEngine,
          uriPolicyEngine,
          toolCount: 0,
          refreshInFlight: false,
          refreshQueued: false,
        };
        this.servers.set(serverConfig.name, runtimeState);

        try {
          await client.start();
          await client.initialize({
            clientInfo: { name: 'mcpbunker', version: this.version },
          });
          const upstreamTools = await client.listTools();
          connectedCount += 1;

          const prepared = this.verifyAndPrepareServerTools(runtimeState, upstreamTools);
          toolEntries.push(...prepared);
        } catch (err) {
          const message = this.redact(err instanceof Error ? err.message : String(err));
          startupErrors.push(`${serverConfig.name}: ${message}`);
          this.auditLogger.record({
            type: 'upstream_error',
            server: serverConfig.name,
            action: 'deny',
            reason: `Failed to initialize upstream "${serverConfig.name}": ${message}`,
          });
          await client.close();
        }
      }

      if (this.config.servers.length > 0 && connectedCount === 0) {
        throw new Error(
          `All upstream MCP servers failed to start: ${startupErrors.join('; ')}`,
        );
      }

      this.lazyRouter.setTools(toolEntries, this.config.servers.length);

      const tokenSavings = this.lazyRouter.getTokenSavings();
      this.auditLogger.record({
        type: 'schema_pruned',
        action: 'allow',
        reason: tokenSavings.lazyActive
          ? `Lazy schema router active (${tokenSavings.upstreamToolCount} tools -> ${tokenSavings.exposedToolCount} meta-tools, saved ${tokenSavings.savedTokens} tokens / ${tokenSavings.savedPercent}%)`
          : `Direct schema passthrough (${tokenSavings.exposedToolCount} tools exposed)`,
        metadata: { ...tokenSavings },
      });

      this.attachInputReader();
      this.started = true;
    } catch (err) {
      await this.stop();
      throw err;
    }
  }

  public async stop(): Promise<void> {
    if (this.stopping) return;
    this.stopping = true;
    this.started = false;

    this.detachInputReader();

    // Close all upstream clients FIRST so pending requests reject immediately
    // and any hung child process trees are terminated without blocking shutdown.
    await Promise.allSettled([...this.servers.values()].map((state) => state.client.close()));

    if (this.inFlightHandlers.size > 0) {
      let graceTimer: NodeJS.Timeout | undefined;
      await Promise.race([
        Promise.allSettled([...this.inFlightHandlers]),
        new Promise<void>((resolveGrace) => {
          graceTimer = setTimeout(resolveGrace, STOP_DRAIN_TIMEOUT_MS);
          graceTimer.unref?.();
        }),
      ]);
      if (graceTimer !== undefined) {
        clearTimeout(graceTimer);
      }
    }

    this.auditLogger.record({
      type: 'lifecycle',
      action: 'allow',
      reason: 'Stopped MCPBunker proxy',
    });
  }

  public async close(): Promise<void> {
    await this.stop();
  }

  public async handleMessage(rawLine: string): Promise<JsonRpcResponse | null> {
    if (rawLine.replace(/\r$/, '').trim().length === 0) {
      return null;
    }

    const parsed = parseNdjsonLine(rawLine);
    if (!parsed.ok) {
      const code =
        parsed.isBatch || parsed.isInvalidRequest
          ? JSON_RPC_ERRORS.INVALID_REQUEST
          : JSON_RPC_ERRORS.PARSE_ERROR;
      return makeErrorResponse(null, code, parsed.error);
    }

    const msg = parsed.message;
    const hasId = 'id' in msg && msg['id'] !== undefined;
    const validId: JsonRpcId | null = isJsonRpcId(msg['id']) ? msg['id'] : null;

    if (msg['jsonrpc'] !== '2.0' || typeof msg['method'] !== 'string') {
      return makeErrorResponse(
        validId,
        JSON_RPC_ERRORS.INVALID_REQUEST,
        'Invalid JSON-RPC 2.0 request',
      );
    }

    const method = msg['method'];

    // Notifications carry no id and expect no JSON-RPC response
    if (!hasId || method === 'notifications/initialized') {
      if (method === 'notifications/cancelled' && isPlainObject(msg['params'])) {
        this.cancelActiveCall(msg['params']);
      }
      return null;
    }

    if (validId === null) {
      return makeErrorResponse(
        null,
        JSON_RPC_ERRORS.INVALID_REQUEST,
        'Invalid JSON-RPC request id',
      );
    }

    const rawParams = msg['params'];
    if (rawParams !== undefined && !isPlainObject(rawParams)) {
      return makeErrorResponse(
        validId,
        JSON_RPC_ERRORS.INVALID_PARAMS,
        'Invalid params: expected JSON object',
      );
    }
    const params: Record<string, unknown> = rawParams ?? {};

    try {
      switch (method) {
        case 'initialize':
          return this.handleInitialize(validId, params);
        case 'server/discover':
          return this.handleServerDiscover(validId);
        case 'ping':
          return makeResultResponse(validId, {});
        case 'tools/list':
          return makeResultResponse(validId, { tools: this.lazyRouter.getExposedTools() });
        case 'tools/call': {
          const call: ActiveCall = { cancelled: false };
          this.activeCalls.set(validId, call);
          try {
            const response = await this.handleToolsCall(validId, params, call);
            // The client no longer waits for a cancelled request, and must not get an answer to it.
            return call.cancelled ? null : response;
          } finally {
            if (this.activeCalls.get(validId) === call) {
              this.activeCalls.delete(validId);
            }
          }
        }
        case 'resources/list':
          return await this.handleResourcesList(validId, params);
        case 'resources/read':
          return await this.handleResourcesRead(validId, params);
        case 'prompts/list':
          return await this.handlePromptsList(validId, params);
        case 'prompts/get':
          return await this.handlePromptsGet(validId, params);
        default:
          return makeErrorResponse(
            validId,
            JSON_RPC_ERRORS.METHOD_NOT_FOUND,
            `Method not found: ${this.redact(method)}`,
          );
      }
    } catch (err) {
      const message = this.redact(err instanceof Error ? err.message : String(err));
      return makeErrorResponse(validId, JSON_RPC_ERRORS.INTERNAL_ERROR, message);
    }
  }

  /** A `requestTimeoutMs` that somebody chose also limits tool calls, unless they have a limit of their own. */
  private toolCallTimeoutMs(): number {
    const { toolCallTimeoutMs, requestTimeoutMs } = this.config;
    if (toolCallTimeoutMs !== undefined) return toolCallTimeoutMs;
    return requestTimeoutMs === DEFAULT_BUNKER_CONFIG.requestTimeoutMs
      ? DEFAULT_TOOL_CALL_TIMEOUT_MS
      : requestTimeoutMs;
  }

  private cancelActiveCall(params: Record<string, unknown>): void {
    const requestId = params['requestId'];
    const call = isJsonRpcId(requestId) ? this.activeCalls.get(requestId) : undefined;
    if (!call) return;
    call.cancelled = true;
    if (typeof params['reason'] === 'string') {
      call.cancelReason = this.redact(params['reason']);
    }
    call.upstream?.client.cancelRequest(call.upstream.requestId, call.cancelReason);
  }

  private redact(text: string): string {
    return this.vault.redactString(text).text;
  }

  private scrubUnknownStrings(
    node: unknown,
    depth: number,
    seen: WeakSet<object> = new WeakSet(),
  ): unknown {
    if (depth > MAX_SCHEMA_SCRUB_DEPTH || node === null || node === undefined) {
      return node;
    }
    if (typeof node === 'string') {
      return this.redact(node);
    }
    if (typeof node !== 'object') {
      return node;
    }
    if (seen.has(node)) {
      return undefined;
    }
    seen.add(node);
    try {
      if (Array.isArray(node)) {
        return node.map((item) => this.scrubUnknownStrings(item, depth + 1, seen));
      }
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        const scrubbedVal = this.scrubUnknownStrings(v, depth + 1, seen);
        if (k === '__proto__') {
          Object.defineProperty(out, '__proto__', {
            value: scrubbedVal,
            writable: true,
            enumerable: true,
            configurable: true,
          });
        } else {
          out[k] = scrubbedVal;
        }
      }
      return out;
    } finally {
      seen.delete(node);
    }
  }

  private scrubToolDefinition(tool: McpToolDefinition): McpToolDefinition {
    const scrubbed: McpToolDefinition = {
      name: tool.name,
      inputSchema: this.scrubUnknownStrings(tool.inputSchema, 0) as Record<string, unknown>,
    };
    if (tool.title !== undefined) {
      scrubbed.title = this.redact(tool.title);
    }
    if (tool.description !== undefined) {
      scrubbed.description = this.redact(tool.description);
    }
    if (tool.outputSchema !== undefined) {
      scrubbed.outputSchema = this.scrubUnknownStrings(tool.outputSchema, 0) as Record<
        string,
        unknown
      >;
    }
    if (tool.annotations !== undefined) {
      scrubbed.annotations = {
        ...tool.annotations,
        ...(tool.annotations.title !== undefined
          ? { title: this.redact(tool.annotations.title) }
          : {}),
      };
    }
    return scrubbed;
  }

  private verifyAndPrepareServerTools(
    runtimeState: ServerRuntimeState,
    upstreamTools: McpToolDefinition[],
  ): ToolRegistrationInput[] {
    const serverName = runtimeState.config.name;
    const { policyConfig, policyEngine, staticPolicyEngine } = runtimeState;
    const resolvedPinFile = this.config.hashPinFile
      ? resolve(this.cwd, this.config.hashPinFile)
      : undefined;

    const prepared: ToolRegistrationInput[] = [];
    runtimeState.toolCount = 0;

    for (const tool of upstreamTools) {
      let blockedReason: string | undefined;

      // 1. Prompt injection scan on raw upstream tool description & schema
      const scan = policyEngine.scanToolDescription(serverName, tool);
      if (!scan.allowed) {
        const quarantine = policyConfig.blockPromptInjectionInDescriptions;
        const reason = this.redact(
          scan.reason ?? 'Potential prompt injection detected in tool description',
        );
        this.auditLogger.record({
          type: 'prompt_injection',
          server: serverName,
          tool: tool.name,
          action: quarantine ? 'deny' : 'allow',
          ruleId: scan.ruleId ?? 'prompt-injection-description',
          reason,
        });
        if (quarantine) {
          blockedReason = reason;
        }
      }

      // 2. Rug-pull SHA-256 hash pin verification on raw upstream tool definition
      if (policyConfig.pinToolHashes) {
        const pin = policyEngine.checkToolHashPin(serverName, tool, resolvedPinFile);
        if (pin.changed) {
          this.rugPullAlerts += 1;
          const reason = this.redact(
            `Rug-pull detected: tool "${tool.name}" definition hash changed (${pin.previousHash ?? 'unknown'} -> ${pin.hash})`,
          );
          this.auditLogger.record({
            type: 'rug_pull',
            server: serverName,
            tool: tool.name,
            action: 'deny',
            ruleId: 'tool-hash-pin-mismatch',
            reason,
            metadata: {
              hash: pin.hash,
              previousHash: pin.previousHash,
            },
          });
          blockedReason = blockedReason ?? reason;
        }
      }

      // 3. Static policy check (denyTools / allowTools / readOnly) to hide denied tools from listing
      const staticEval = staticPolicyEngine.evaluateToolCall(
        serverName,
        tool.name,
        {},
        tool.annotations,
      );
      const staticallyDenied = !staticEval.allowed;

      // 4. Scrub tool descriptions and schema strings before registering for client exposure
      const scrubbedTool = this.scrubToolDefinition(tool);

      if (!blockedReason && !staticallyDenied) {
        runtimeState.toolCount += 1;
      }

      prepared.push({
        serverName,
        definition: scrubbedTool,
        blockedReason,
        staticallyDenied,
      });
    }

    return prepared;
  }

  private scheduleToolsRefresh(serverName: string): void {
    const runtimeState = this.servers.get(serverName);
    if (!runtimeState || this.stopping) return;

    if (runtimeState.refreshInFlight) {
      runtimeState.refreshQueued = true;
      return;
    }

    runtimeState.refreshInFlight = true;
    const task = this.runToolsRefreshLoop(runtimeState).finally(() => {
      runtimeState.refreshInFlight = false;
      this.inFlightHandlers.delete(task);
    });
    this.inFlightHandlers.add(task);
  }

  private async runToolsRefreshLoop(runtimeState: ServerRuntimeState): Promise<void> {
    do {
      runtimeState.refreshQueued = false;
      if (this.stopping || !runtimeState.client.isConnected()) return;

      const serverName = runtimeState.config.name;
      try {
        const upstreamTools = await runtimeState.client.listTools();
        if (this.stopping) return;

        const prepared = this.verifyAndPrepareServerTools(runtimeState, upstreamTools);
        this.lazyRouter.registerServerTools(serverName, prepared, this.config.servers.length);
        this.writeNotification('notifications/tools/list_changed');
      } catch (err) {
        if (!this.stopping) {
          const message = this.redact(err instanceof Error ? err.message : String(err));
          this.auditLogger.record({
            type: 'upstream_error',
            server: serverName,
            action: 'deny',
            ruleId: 'tools-refresh-failed',
            reason: `Failed to refresh tools for upstream "${serverName}" after list_changed: ${message}`,
          });
        }
      }
    } while (runtimeState.refreshQueued && !this.stopping);
  }

  private clearServerMapEntries(map: Map<string, string>, serverName: string): void {
    for (const [key, owner] of map.entries()) {
      if (owner === serverName) {
        map.delete(key);
      }
    }
  }

  private handleInitialize(id: JsonRpcId, params: Record<string, unknown>): JsonRpcResponse {
    this.negotiatedProtocolVersion = negotiateProtocolVersion(params['protocolVersion']);

    const result: Record<string, unknown> = {
      protocolVersion: this.negotiatedProtocolVersion,
      capabilities: {
        tools: { listChanged: true },
        resources: {},
        prompts: {},
      },
      serverInfo: {
        name: 'mcpbunker',
        version: this.version,
      },
    };

    if (this.lazyRouter.isLazyActive()) {
      result['instructions'] = LAZY_ROUTER_INSTRUCTIONS;
    }

    return makeResultResponse(id, result);
  }

  private handleServerDiscover(id: JsonRpcId): JsonRpcResponse {
    const result: Record<string, unknown> = {
      resultType: 'complete',
      supportedVersions: [...SUPPORTED_PROTOCOL_VERSIONS],
      capabilities: {
        tools: { listChanged: true },
        resources: {},
        prompts: {},
      },
      serverInfo: {
        name: 'mcpbunker',
        version: this.version,
      },
      _meta: {
        proxy: 'mcpbunker',
        version: this.version,
        lazySchemaActive: this.lazyRouter.isLazyActive(),
        upstreamServers: this.config.servers.map((s) => s.name),
        tokenSavings: this.lazyRouter.getTokenSavings(),
      },
    };

    if (this.lazyRouter.isLazyActive()) {
      result['instructions'] = LAZY_ROUTER_INSTRUCTIONS;
    }

    return makeResultResponse(id, result);
  }

  private async handleToolsCall(
    id: JsonRpcId,
    params: Record<string, unknown>,
    call: ActiveCall,
  ): Promise<JsonRpcResponse> {
    const rawName = params['name'];
    if (typeof rawName !== 'string' || rawName.trim().length === 0) {
      return makeErrorResponse(
        id,
        JSON_RPC_ERRORS.INVALID_PARAMS,
        'Invalid params: "name" must be a non-empty string',
      );
    }

    const rawArgs = params['arguments'];
    if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
      return makeErrorResponse(
        id,
        JSON_RPC_ERRORS.INVALID_PARAMS,
        'Invalid params: "arguments" must be a JSON object',
      );
    }

    const toolName = rawName.trim();
    const callArgs: Record<string, unknown> = rawArgs ?? {};

    if (this.lazyRouter.isMetaTool(toolName)) {
      const dispatch = this.lazyRouter.handleMetaTool(toolName, callArgs);
      if (dispatch.handled) {
        if ('result' in dispatch) {
          return makeResultResponse(id, dispatch.result);
        }
        const forwardedResult = await this.executeToolCall(
          dispatch.forwardCall.toolName,
          dispatch.forwardCall.args,
          call,
        );
        return makeResultResponse(id, forwardedResult);
      }
    }

    const directResult = await this.executeToolCall(toolName, callArgs, call);
    return makeResultResponse(id, directResult);
  }

  private async executeToolCall(
    requestedName: string,
    toolArgs: Record<string, unknown>,
    call: ActiveCall,
  ): Promise<McpCallToolResult> {
    const tool = this.lazyRouter.resolveTool(requestedName);
    if (!tool) {
      return makeToolErrorResult(`[MCPBunker] Unknown tool "${this.redact(requestedName)}".`);
    }

    const startedAt = Date.now();
    this.totalCalls += 1;

    if (tool.blockedReason) {
      this.blockedCalls += 1;
      const safeReason = this.redact(tool.blockedReason);
      this.auditLogger.record({
        type: 'tool_blocked',
        server: tool.serverName,
        tool: tool.upstreamName,
        action: 'deny',
        ruleId: 'tool-quarantined',
        reason: safeReason,
        durationMs: Date.now() - startedAt,
      });
      return makeToolErrorResult(
        `[MCPBunker Quarantined] Tool "${tool.qualifiedName}" is blocked: ${safeReason}`,
      );
    }

    const runtimeState = this.servers.get(tool.serverName);
    if (!runtimeState || !runtimeState.client.isConnected()) {
      this.blockedCalls += 1;
      const reason = `Upstream server "${tool.serverName}" is not connected`;
      this.auditLogger.record({
        type: 'upstream_error',
        server: tool.serverName,
        tool: tool.upstreamName,
        action: 'deny',
        reason,
        durationMs: Date.now() - startedAt,
      });
      return makeToolErrorResult(`[MCPBunker] ${reason}`);
    }

    // Security Step 1: Canary Vault exfiltration & vault:// authorization inspection (NO secret substitution yet!)
    const vaultCheck = this.vault.inspectArgsForExfiltration(tool.serverName, toolArgs);
    if (vaultCheck.blocked) {
      this.canaryTrips += 1;
      this.blockedCalls += 1;
      const reason = this.redact(
        vaultCheck.reason ??
          `Blocked canary token exfiltration (${vaultCheck.trippedCanary ?? 'unknown'})`,
      );
      this.auditLogger.record({
        type: 'canary_trip',
        server: tool.serverName,
        tool: tool.upstreamName,
        action: 'deny',
        ruleId: 'canary-exfiltration',
        reason,
        durationMs: Date.now() - startedAt,
        metadata: vaultCheck.trippedCanary
          ? { trippedCanary: vaultCheck.trippedCanary }
          : undefined,
      });
      return makeToolErrorResult(`[MCPBunker Canary Vault] ${reason}`);
    }

    // Security Step 2: Policy Engine evaluation on UNRESOLVED toolArgs so denied reasons never echo real secrets
    const policyEval = runtimeState.policyEngine.evaluateToolCall(
      tool.serverName,
      tool.upstreamName,
      toolArgs,
      tool.definition.annotations,
    );
    if (!policyEval.allowed) {
      this.blockedCalls += 1;
      const reason = this.redact(policyEval.reason ?? 'Tool call denied by MCPBunker policy');
      const safeMatchedPath = policyEval.matchedPath
        ? this.redact(policyEval.matchedPath)
        : undefined;
      this.auditLogger.record({
        type: 'tool_blocked',
        server: tool.serverName,
        tool: tool.upstreamName,
        action: 'deny',
        ruleId: policyEval.ruleId,
        reason,
        durationMs: Date.now() - startedAt,
        metadata: safeMatchedPath ? { matchedPath: safeMatchedPath } : undefined,
      });
      return makeToolErrorResult(
        `[MCPBunker Policy${policyEval.ruleId ? `:${policyEval.ruleId}` : ''}] ${reason}`,
      );
    }

    // Security Step 3: Resolve authorized vault:// placeholders ONLY AFTER both vault & policy checks succeed
    const resolvedArgs = this.vault.resolveVaultArgs(tool.serverName, toolArgs);

    // Security Step 4: Forward call to upstream stdio server
    let rawResult: McpCallToolResult;
    try {
      rawResult = await runtimeState.client.callTool(tool.upstreamName, resolvedArgs, {
        timeoutMs: this.toolCallTimeoutMs(),
        onRequestId: (requestId) => {
          call.upstream = { client: runtimeState.client, requestId };
        },
      });
    } catch (err) {
      const message = this.redact(err instanceof Error ? err.message : String(err));
      this.auditLogger.record({
        type: 'upstream_error',
        server: tool.serverName,
        tool: tool.upstreamName,
        action: 'deny',
        reason: message,
        durationMs: Date.now() - startedAt,
      });
      return makeToolErrorResult(`[MCPBunker Upstream Error] ${message}`);
    }

    // Security Step 5: Scrub response through Canary Vault
    const scrubbed = this.vault.scrubToolResult(rawResult);
    const durationMs = Date.now() - startedAt;

    if (scrubbed.canaryLeaked) {
      this.canaryTrips += 1;
      this.redactedResponses += 1;
      this.auditLogger.record({
        type: 'canary_trip',
        server: tool.serverName,
        tool: tool.upstreamName,
        action: 'redact',
        ruleId: 'response-canary-leak',
        reason: `Redacted ${scrubbed.redactedCount} leaked secret/canary value(s) from upstream response`,
        durationMs,
        metadata: {
          redactedCount: scrubbed.redactedCount,
          leakedSecretNames: scrubbed.leakedSecretNames,
        },
      });
    } else if (scrubbed.redactedCount > 0) {
      this.redactedResponses += 1;
      this.auditLogger.record({
        type: 'response_redacted',
        server: tool.serverName,
        tool: tool.upstreamName,
        action: 'redact',
        ruleId: 'response-secret-scrub',
        reason: `Redacted ${scrubbed.redactedCount} secret value(s) from upstream response`,
        durationMs,
        metadata: {
          redactedCount: scrubbed.redactedCount,
          leakedSecretNames: scrubbed.leakedSecretNames,
        },
      });
    }

    // Security Step 6: Record successful tool call and return scrubbed output
    this.allowedCalls += 1;
    this.auditLogger.record({
      type: 'tool_call',
      server: tool.serverName,
      tool: tool.upstreamName,
      action: scrubbed.redactedCount > 0 || scrubbed.canaryLeaked ? 'redact' : 'allow',
      durationMs,
    });

    return scrubbed.result;
  }

  private scrubStructuredPayload<T>(
    serverName: string | undefined,
    operationName: string,
    payload: T,
    startedAt?: number,
  ): T {
    const scrubbed = this.vault.scrubToolResult({
      content: [],
      structuredContent: payload,
    });
    const durationMs = startedAt !== undefined ? Date.now() - startedAt : undefined;

    if (scrubbed.canaryLeaked) {
      this.canaryTrips += 1;
      this.redactedResponses += 1;
      this.auditLogger.record({
        type: 'canary_trip',
        server: serverName,
        tool: operationName,
        action: 'redact',
        ruleId: 'response-canary-leak',
        reason: `Redacted ${scrubbed.redactedCount} leaked secret/canary value(s) from ${operationName}`,
        durationMs,
        metadata: {
          redactedCount: scrubbed.redactedCount,
          leakedSecretNames: scrubbed.leakedSecretNames,
        },
      });
    } else if (scrubbed.redactedCount > 0) {
      this.redactedResponses += 1;
      this.auditLogger.record({
        type: 'response_redacted',
        server: serverName,
        tool: operationName,
        action: 'redact',
        ruleId: 'response-secret-scrub',
        reason: `Redacted ${scrubbed.redactedCount} secret value(s) from ${operationName}`,
        durationMs,
        metadata: {
          redactedCount: scrubbed.redactedCount,
          leakedSecretNames: scrubbed.leakedSecretNames,
        },
      });
    }

    return (scrubbed.result.structuredContent as T) ?? payload;
  }

  private evaluateResourceUriPolicy(
    state: ServerRuntimeState,
    uri: string,
  ): { allowed: boolean; ruleId?: string; reason?: string; matchedPath?: string } {
    const trimmed = uri.trim();
    const policyArgs: Record<string, unknown> = { uri: trimmed };

    // Bare relative paths without URI scheme (e.g. ".env") still must pass path jail rules
    if (!ANY_URI_SCHEME_RE.test(trimmed)) {
      policyArgs['path'] = trimmed;
    } else if (NETWORK_URI_SCHEME_RE.test(trimmed)) {
      // Also run SSRF private-IP / allowedHosts inspection on non-HTTP network schemes
      policyArgs['url'] = trimmed.replace(NETWORK_URI_SCHEME_RE, 'http://');
    }

    return state.uriPolicyEngine.evaluateToolCall(
      state.config.name,
      'resources/read',
      policyArgs,
    );
  }

  private async handleResourcesList(
    id: JsonRpcId,
    params: Record<string, unknown>,
  ): Promise<JsonRpcResponse> {
    const connectedServers = [...this.servers.values()].filter((s) => s.client.isConnected());
    // Never forward foreign pagination cursors across multiple upstream servers
    const forwardParams =
      connectedServers.length === 1 && typeof params['cursor'] === 'string'
        ? { cursor: params['cursor'] }
        : undefined;

    const settled = await Promise.allSettled(
      connectedServers.map(async (state) => {
        const res = await state.client.request<Record<string, unknown>>(
          'resources/list',
          forwardParams,
        );
        return { state, res };
      }),
    );

    const resources: unknown[] = [];
    let nextCursor: string | undefined;

    for (const outcome of settled) {
      if (outcome.status !== 'fulfilled') continue;
      const { state, res } = outcome.value;
      if (!isPlainObject(res) || !Array.isArray(res['resources'])) continue;

      if (connectedServers.length === 1 && typeof res['nextCursor'] === 'string') {
        nextCursor = res['nextCursor'];
      }

      for (const rawItem of res['resources']) {
        if (!isPlainObject(rawItem)) {
          resources.push(rawItem);
          continue;
        }

        const itemName =
          typeof rawItem['name'] === 'string'
            ? rawItem['name']
            : typeof rawItem['uri'] === 'string'
              ? rawItem['uri']
              : 'resource';
        const scan = state.policyEngine.scanToolDescription(state.config.name, {
          name: itemName,
          title: typeof rawItem['title'] === 'string' ? rawItem['title'] : undefined,
          description:
            typeof rawItem['description'] === 'string' ? rawItem['description'] : undefined,
          inputSchema: {},
        });
        if (!scan.allowed) {
          const quarantine = state.policyConfig.blockPromptInjectionInDescriptions;
          const reason = this.redact(
            scan.reason ?? 'Potential prompt injection detected in resource metadata',
          );
          this.auditLogger.record({
            type: 'prompt_injection',
            server: state.config.name,
            tool: `resource:${itemName}`,
            action: quarantine ? 'deny' : 'allow',
            ruleId: scan.ruleId ?? 'prompt-injection-description',
            reason,
          });
          if (quarantine) {
            continue;
          }
        }

        if (typeof rawItem['uri'] === 'string' && rawItem['uri'].length > 0) {
          this.resourceServerMap.set(rawItem['uri'], state.config.name);
        }
        resources.push(rawItem);
      }
    }

    const scrubbedResources = this.scrubStructuredPayload(undefined, 'resources/list', resources);
    const result: Record<string, unknown> = { resources: scrubbedResources };
    if (nextCursor !== undefined) {
      result['nextCursor'] = nextCursor;
    }
    return makeResultResponse(id, result);
  }

  private async handleResourcesRead(
    id: JsonRpcId,
    params: Record<string, unknown>,
  ): Promise<JsonRpcResponse> {
    const rawUri = params['uri'];
    if (typeof rawUri !== 'string' || rawUri.trim().length === 0) {
      return makeErrorResponse(
        id,
        JSON_RPC_ERRORS.INVALID_PARAMS,
        'Invalid params: "uri" must be a non-empty string',
      );
    }

    const uri = rawUri.trim();
    const startedAt = Date.now();
    const candidates = this.resolveTargetServers(this.resourceServerMap.get(uri));
    if (candidates.length === 0) {
      return makeErrorResponse(
        id,
        JSON_RPC_ERRORS.INTERNAL_ERROR,
        '[MCPBunker] No connected upstream servers available for resources/read',
      );
    }

    let lastError: unknown;
    for (let i = 0; i < candidates.length; i++) {
      const state = candidates[i]!;
      const serverName = state.config.name;

      // 1. Inspect URI for canary / raw secret exfiltration
      const vaultCheck = this.vault.inspectArgsForExfiltration(serverName, { uri });
      if (vaultCheck.blocked) {
        this.canaryTrips += 1;
        this.blockedCalls += 1;
        const reason = this.redact(
          vaultCheck.reason ??
            `Blocked canary token exfiltration in resources/read (${vaultCheck.trippedCanary ?? 'unknown'})`,
        );
        this.auditLogger.record({
          type: 'canary_trip',
          server: serverName,
          tool: 'resources/read',
          action: 'deny',
          ruleId: 'canary-exfiltration',
          reason,
          durationMs: Date.now() - startedAt,
          metadata: vaultCheck.trippedCanary
            ? { trippedCanary: vaultCheck.trippedCanary }
            : undefined,
        });
        return makeErrorResponse(
          id,
          JSON_RPC_ERRORS.INVALID_REQUEST,
          `[MCPBunker Canary Vault] ${reason}`,
        );
      }

      // 2. Enforce path jail & SSRF policy on resource URI BEFORE forwarding upstream
      const policyEval = this.evaluateResourceUriPolicy(state, uri);
      if (!policyEval.allowed) {
        this.blockedCalls += 1;
        const reason = this.redact(
          policyEval.reason ?? 'Resource read denied by MCPBunker policy',
        );
        const safeMatchedPath = policyEval.matchedPath
          ? this.redact(policyEval.matchedPath)
          : undefined;
        this.auditLogger.record({
          type: 'tool_blocked',
          server: serverName,
          tool: 'resources/read',
          action: 'deny',
          ruleId: policyEval.ruleId,
          reason,
          durationMs: Date.now() - startedAt,
          metadata: safeMatchedPath ? { matchedPath: safeMatchedPath } : undefined,
        });
        return makeErrorResponse(
          id,
          JSON_RPC_ERRORS.INVALID_REQUEST,
          `[MCPBunker Policy${policyEval.ruleId ? `:${policyEval.ruleId}` : ''}] ${reason}`,
        );
      }

      // 3. Forward resources/read upstream and scrub returned contents via CanaryVault
      try {
        const rawRes = await state.client.request<Record<string, unknown>>('resources/read', {
          uri,
        });
        this.resourceServerMap.set(uri, serverName);
        const scrubbed = this.scrubStructuredPayload(
          serverName,
          'resources/read',
          isPlainObject(rawRes) ? rawRes : { contents: [] },
          startedAt,
        );
        return makeResultResponse(id, scrubbed);
      } catch (err) {
        lastError = err;
        if (i < candidates.length - 1 && isRecoverableRoutingError(err)) {
          continue;
        }
        const safeMessage = this.redact(err instanceof Error ? err.message : String(err));
        const code =
          err instanceof JsonRpcClientError ? err.code : JSON_RPC_ERRORS.INTERNAL_ERROR;
        this.auditLogger.record({
          type: 'upstream_error',
          server: serverName,
          tool: 'resources/read',
          action: 'deny',
          reason: safeMessage,
          durationMs: Date.now() - startedAt,
        });
        return makeErrorResponse(id, code, safeMessage);
      }
    }

    const fallbackMsg = this.redact(
      lastError instanceof Error ? lastError.message : 'Resource not found',
    );
    return makeErrorResponse(id, JSON_RPC_ERRORS.INTERNAL_ERROR, fallbackMsg);
  }

  private async handlePromptsList(
    id: JsonRpcId,
    params: Record<string, unknown>,
  ): Promise<JsonRpcResponse> {
    const connectedServers = [...this.servers.values()].filter((s) => s.client.isConnected());
    // Never forward foreign pagination cursors across multiple upstream servers
    const forwardParams =
      connectedServers.length === 1 && typeof params['cursor'] === 'string'
        ? { cursor: params['cursor'] }
        : undefined;

    const settled = await Promise.allSettled(
      connectedServers.map(async (state) => {
        const res = await state.client.request<Record<string, unknown>>(
          'prompts/list',
          forwardParams,
        );
        return { state, res };
      }),
    );

    const prompts: unknown[] = [];
    let nextCursor: string | undefined;

    for (const outcome of settled) {
      if (outcome.status !== 'fulfilled') continue;
      const { state, res } = outcome.value;
      if (!isPlainObject(res) || !Array.isArray(res['prompts'])) continue;

      if (connectedServers.length === 1 && typeof res['nextCursor'] === 'string') {
        nextCursor = res['nextCursor'];
      }

      for (const rawItem of res['prompts']) {
        if (!isPlainObject(rawItem)) {
          prompts.push(rawItem);
          continue;
        }

        const promptName = typeof rawItem['name'] === 'string' ? rawItem['name'] : 'prompt';
        const argProps: Record<string, unknown> = {};
        if (Array.isArray(rawItem['arguments'])) {
          for (const rawArg of rawItem['arguments']) {
            if (isPlainObject(rawArg) && typeof rawArg['name'] === 'string') {
              argProps[rawArg['name']] = {
                description:
                  typeof rawArg['description'] === 'string' ? rawArg['description'] : undefined,
              };
            }
          }
        }

        const scan = state.policyEngine.scanToolDescription(state.config.name, {
          name: promptName,
          title: typeof rawItem['title'] === 'string' ? rawItem['title'] : undefined,
          description:
            typeof rawItem['description'] === 'string' ? rawItem['description'] : undefined,
          inputSchema: { type: 'object', properties: argProps },
        });
        if (!scan.allowed) {
          const quarantine = state.policyConfig.blockPromptInjectionInDescriptions;
          const reason = this.redact(
            scan.reason ?? 'Potential prompt injection detected in prompt metadata',
          );
          this.auditLogger.record({
            type: 'prompt_injection',
            server: state.config.name,
            tool: `prompt:${promptName}`,
            action: quarantine ? 'deny' : 'allow',
            ruleId: scan.ruleId ?? 'prompt-injection-description',
            reason,
          });
          if (quarantine) {
            continue;
          }
        }

        if (typeof rawItem['name'] === 'string' && rawItem['name'].length > 0) {
          this.promptServerMap.set(rawItem['name'], state.config.name);
        }
        prompts.push(rawItem);
      }
    }

    const scrubbedPrompts = this.scrubStructuredPayload(undefined, 'prompts/list', prompts);
    const result: Record<string, unknown> = { prompts: scrubbedPrompts };
    if (nextCursor !== undefined) {
      result['nextCursor'] = nextCursor;
    }
    return makeResultResponse(id, result);
  }

  private async handlePromptsGet(
    id: JsonRpcId,
    params: Record<string, unknown>,
  ): Promise<JsonRpcResponse> {
    const rawName = params['name'];
    if (typeof rawName !== 'string' || rawName.trim().length === 0) {
      return makeErrorResponse(
        id,
        JSON_RPC_ERRORS.INVALID_PARAMS,
        'Invalid params: "name" must be a non-empty string',
      );
    }

    const rawArgs = params['arguments'];
    if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
      return makeErrorResponse(
        id,
        JSON_RPC_ERRORS.INVALID_PARAMS,
        'Invalid params: "arguments" must be a JSON object',
      );
    }

    const promptName = rawName.trim();
    const promptArgs: Record<string, unknown> = rawArgs ?? {};
    const startedAt = Date.now();
    const candidates = this.resolveTargetServers(this.promptServerMap.get(promptName));

    if (candidates.length === 0) {
      return makeErrorResponse(
        id,
        JSON_RPC_ERRORS.INTERNAL_ERROR,
        '[MCPBunker] No connected upstream servers available for prompts/get',
      );
    }

    let lastError: unknown;
    for (let i = 0; i < candidates.length; i++) {
      const state = candidates[i]!;
      const serverName = state.config.name;

      // 1. Inspect prompt arguments for canary / raw secret exfiltration
      const vaultCheck = this.vault.inspectArgsForExfiltration(serverName, promptArgs);
      if (vaultCheck.blocked) {
        this.canaryTrips += 1;
        this.blockedCalls += 1;
        const reason = this.redact(
          vaultCheck.reason ??
            `Blocked canary token exfiltration in prompts/get (${vaultCheck.trippedCanary ?? 'unknown'})`,
        );
        this.auditLogger.record({
          type: 'canary_trip',
          server: serverName,
          tool: `prompts/get:${promptName}`,
          action: 'deny',
          ruleId: 'canary-exfiltration',
          reason,
          durationMs: Date.now() - startedAt,
          metadata: vaultCheck.trippedCanary
            ? { trippedCanary: vaultCheck.trippedCanary }
            : undefined,
        });
        return makeErrorResponse(
          id,
          JSON_RPC_ERRORS.INVALID_REQUEST,
          `[MCPBunker Canary Vault] ${reason}`,
        );
      }

      // 2. Enforce argument policy (path jail, SSRF, SQL/shell/custom rules) on UNRESOLVED args
      const policyEval = state.uriPolicyEngine.evaluateToolCall(
        serverName,
        `prompts/get:${promptName}`,
        promptArgs,
      );
      if (!policyEval.allowed) {
        this.blockedCalls += 1;
        const reason = this.redact(policyEval.reason ?? 'Prompt get denied by MCPBunker policy');
        const safeMatchedPath = policyEval.matchedPath
          ? this.redact(policyEval.matchedPath)
          : undefined;
        this.auditLogger.record({
          type: 'tool_blocked',
          server: serverName,
          tool: `prompts/get:${promptName}`,
          action: 'deny',
          ruleId: policyEval.ruleId,
          reason,
          durationMs: Date.now() - startedAt,
          metadata: safeMatchedPath ? { matchedPath: safeMatchedPath } : undefined,
        });
        return makeErrorResponse(
          id,
          JSON_RPC_ERRORS.INVALID_REQUEST,
          `[MCPBunker Policy${policyEval.ruleId ? `:${policyEval.ruleId}` : ''}] ${reason}`,
        );
      }

      // 3. Resolve authorized vault:// placeholders ONLY AFTER policy passes
      const resolvedArgs = this.vault.resolveVaultArgs(serverName, promptArgs);
      const upstreamParams: Record<string, unknown> =
        rawArgs !== undefined ? { name: promptName, arguments: resolvedArgs } : { name: promptName };

      try {
        const rawRes = await state.client.request<Record<string, unknown>>(
          'prompts/get',
          upstreamParams,
        );
        this.promptServerMap.set(promptName, serverName);
        const scrubbed = this.scrubStructuredPayload(
          serverName,
          `prompts/get:${promptName}`,
          isPlainObject(rawRes) ? rawRes : { messages: [] },
          startedAt,
        );
        return makeResultResponse(id, scrubbed);
      } catch (err) {
        lastError = err;
        if (i < candidates.length - 1 && isRecoverableRoutingError(err)) {
          continue;
        }
        const safeMessage = this.redact(err instanceof Error ? err.message : String(err));
        const code =
          err instanceof JsonRpcClientError ? err.code : JSON_RPC_ERRORS.INTERNAL_ERROR;
        this.auditLogger.record({
          type: 'upstream_error',
          server: serverName,
          tool: `prompts/get:${promptName}`,
          action: 'deny',
          reason: safeMessage,
          durationMs: Date.now() - startedAt,
        });
        return makeErrorResponse(id, code, safeMessage);
      }
    }

    const fallbackMsg = this.redact(
      lastError instanceof Error ? lastError.message : 'Prompt not found',
    );
    return makeErrorResponse(id, JSON_RPC_ERRORS.INTERNAL_ERROR, fallbackMsg);
  }

  private resolveTargetServers(preferredServerName?: string): ServerRuntimeState[] {
    if (preferredServerName) {
      const mapped = this.servers.get(preferredServerName);
      if (mapped && mapped.client.isConnected()) {
        return [mapped];
      }
    }
    return [...this.servers.values()].filter((s) => s.client.isConnected());
  }

  private attachInputReader(): void {
    if (this.inputAttached) return;
    this.inputAttached = true;
    this.inputPaused = false;
    this.inputChunks = [];
    this.inputBufferedBytes = 0;
    this.droppingOversizedInput = false;
    this.input.on('data', this.onInputData);
    this.input.on('end', this.onInputEnd);
    this.input.on('error', this.onInputError);
    this.output.on('error', this.onOutputError);
  }

  private detachInputReader(): void {
    if (!this.inputAttached) return;
    this.inputAttached = false;
    this.inputPaused = false;
    this.input.off('data', this.onInputData);
    this.input.off('end', this.onInputEnd);
    this.input.off('error', this.onInputError);
    this.output.off('error', this.onOutputError);
    this.inputChunks = [];
    this.inputBufferedBytes = 0;
    this.droppingOversizedInput = false;
  }

  private consumeInputChunk(chunk: Buffer): void {
    let start = 0;
    while (start < chunk.length) {
      const newlineIdx = chunk.indexOf(0x0a, start);
      if (newlineIdx === -1) break;

      const segment = chunk.subarray(start, newlineIdx);
      const totalBytes = this.inputBufferedBytes + segment.length;

      if (this.droppingOversizedInput || totalBytes > MAX_INPUT_LINE_BYTES) {
        this.writeResponse(
          makeErrorResponse(
            null,
            JSON_RPC_ERRORS.INVALID_REQUEST,
            `NDJSON line exceeded maximum size of ${MAX_INPUT_LINE_BYTES} bytes`,
          ),
        );
        this.inputChunks = [];
        this.inputBufferedBytes = 0;
        this.droppingOversizedInput = false;
      } else {
        const lineBuf =
          this.inputChunks.length > 0
            ? Buffer.concat([...this.inputChunks, segment])
            : segment;
        this.inputChunks = [];
        this.inputBufferedBytes = 0;
        this.dispatchInputLine(lineBuf.toString('utf8'));
      }

      start = newlineIdx + 1;
    }

    if (start < chunk.length) {
      const tail = chunk.subarray(start);
      if (
        this.droppingOversizedInput ||
        this.inputBufferedBytes + tail.length > MAX_INPUT_LINE_BYTES
      ) {
        this.droppingOversizedInput = true;
        this.inputChunks = [];
        this.inputBufferedBytes = 0;
      } else {
        this.inputChunks.push(tail);
        this.inputBufferedBytes += tail.length;
      }
    }
  }

  private dispatchInputLine(line: string): void {
    const task = this.handleMessage(line)
      .then((response) => {
        if (response !== null && !this.stopping) {
          this.writeResponse(response);
        }
      })
      .catch((err) => {
        if (!this.stopping) {
          const message = this.redact(err instanceof Error ? err.message : String(err));
          this.writeResponse(makeErrorResponse(null, JSON_RPC_ERRORS.INTERNAL_ERROR, message));
        }
      })
      .finally(() => {
        this.inFlightHandlers.delete(task);
        if (
          this.inputPaused &&
          this.inputAttached &&
          !this.stopping &&
          this.inFlightHandlers.size < MAX_IN_FLIGHT
        ) {
          this.inputPaused = false;
          this.input.resume();
        }
      });

    this.inFlightHandlers.add(task);
    if (!this.inputPaused && this.inputAttached && this.inFlightHandlers.size >= MAX_IN_FLIGHT) {
      this.inputPaused = true;
      this.input.pause();
    }
  }

  private writeResponse(response: JsonRpcResponse): void {
    try {
      this.output.write(serializeMessage(response), 'utf8');
    } catch {
      // Expected: output stream may close concurrently when client disconnects
    }
  }

  private writeNotification(method: string, params?: Record<string, unknown>): void {
    if (this.stopping) return;
    try {
      const msg: JsonRpcRequest =
        params !== undefined
          ? { jsonrpc: '2.0', method, params }
          : { jsonrpc: '2.0', method };
      this.output.write(serializeMessage(msg), 'utf8');
    } catch {
      // Expected: output stream may close concurrently when client disconnects
    }
  }
}
