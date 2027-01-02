export type JsonRpcId = string | number;

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: JsonRpcId;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: JsonRpcId | null;
  result?: unknown;
  error?: JsonRpcErrorObject;
}

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpToolDefinition {
  name: string;
  title?: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
}

export interface McpContentBlock {
  type: string;
  text?: string;
  mimeType?: string;
  data?: string;
  uri?: string;
  name?: string;
  resource?: {
    uri: string;
    mimeType?: string;
    text?: string;
    blob?: string;
  };
  [key: string]: unknown;
}

export interface McpCallToolResult {
  content: McpContentBlock[];
  structuredContent?: unknown;
  isError?: boolean;
}

export interface UpstreamServerConfig {
  name: string;
  command: string;
  args: string[];
  env?: Record<string, string>;
  cwd?: string;
  presets?: string[];
}

export interface ArgRegexRule {
  toolPattern: string;
  argPath?: string;
  denyPattern: string;
  reason: string;
  /**
   * `false` leaves out prose and file text (`content`, `body`, `title`, ...) that the tool only stores, like the
   * built-in checks do. Without it, the rule searches every argument.
   */
  storedText?: boolean;
  /** `true` tells capital letters apart, for options such as `git branch -D` and `-d`. */
  caseSensitive?: boolean;
}

export interface PolicyConfig {
  readOnly: boolean;
  allowTools: string[];
  denyTools: string[];
  blockDestructiveSql: boolean;
  blockDangerousShell: boolean;
  allowedPaths: string[];
  deniedPaths: string[];
  allowedHosts: string[];
  blockPrivateIps: boolean;
  argDenyRules: ArgRegexRule[];
  maxCallsPerMinute: number;
  /**
   * Also search prose and file text (`content`, `body`, `title`, ...) for SQL, shell commands, paths and
   * addresses. Off by default: such text is stored, not run, and ordinary files are full of matches.
   */
  inspectTextContent?: boolean;
  pinToolHashes: boolean;
  blockPromptInjectionInDescriptions: boolean;
}

export interface VaultSecretSpec {
  /** Secret logical name (e.g. "STRIPE_API_KEY") */
  name: string;
  /** Environment variable name on host holding the real value */
  envVar: string;
  /** Optional list of upstream server names allowed to receive the real secret */
  allowedServers?: string[];
}

export interface VaultConfig {
  enabled: boolean;
  secrets: VaultSecretSpec[];
  canaryPrefix: string;
  scrubResponses: boolean;
  blockCanaryExfiltration: boolean;
}

export interface LazySchemaConfig {
  enabled: boolean;
  /** Minimum number of upstream tools before engaging lazy meta-router (default 6) */
  thresholdTools: number;
  /** Max description length when returning search results */
  maxDescriptionChars: number;
}

export interface DashboardConfig {
  enabled: boolean;
  port: number;
  host: string;
}

export interface AuditConfig {
  logFile?: string;
  maxMemoryEvents: number;
}

export interface BunkerConfig {
  servers: UpstreamServerConfig[];
  presets: string[];
  policy: PolicyConfig;
  vault: VaultConfig;
  lazy: LazySchemaConfig;
  dashboard: DashboardConfig;
  audit: AuditConfig;
  hashPinFile?: string;
  requestTimeoutMs: number;
  /** Time limit of one tool call. Without it: `requestTimeoutMs` if the config sets it, else 5 minutes. */
  toolCallTimeoutMs?: number;
}

export type PolicyAction = 'allow' | 'deny' | 'redact';

export interface PolicyEvaluation {
  allowed: boolean;
  ruleId?: string;
  reason?: string;
  matchedPath?: string;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  type:
    | 'tool_call'
    | 'tool_blocked'
    | 'canary_trip'
    | 'response_redacted'
    | 'rug_pull'
    | 'prompt_injection'
    | 'schema_pruned'
    | 'upstream_error'
    | 'lifecycle';
  server?: string;
  tool?: string;
  action: PolicyAction;
  ruleId?: string;
  reason?: string;
  durationMs?: number;
  metadata?: Record<string, unknown>;
}

export interface TokenSavingsStats {
  upstreamToolCount: number;
  exposedToolCount: number;
  rawSchemaTokens: number;
  exposedSchemaTokens: number;
  savedTokens: number;
  savedPercent: number;
  lazyActive: boolean;
}

export interface BunkerRuntimeStats {
  startedAt: string;
  version: string;
  servers: Array<{ name: string; connected: boolean; toolCount: number }>;
  totalCalls: number;
  allowedCalls: number;
  blockedCalls: number;
  canaryTrips: number;
  redactedResponses: number;
  rugPullAlerts: number;
  tokenSavings: TokenSavingsStats;
}
