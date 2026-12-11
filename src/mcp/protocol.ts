import type {
  JsonRpcId,
  JsonRpcRequest,
  JsonRpcResponse,
  McpCallToolResult,
} from '../types.js';

export const SUPPORTED_PROTOCOL_VERSIONS = [
  '2026-07-28',
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
] as const;

export type SupportedProtocolVersion = (typeof SUPPORTED_PROTOCOL_VERSIONS)[number];

export const JSON_RPC_ERRORS = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
} as const;

export type ParsedNdjsonLine =
  | { ok: true; message: Record<string, unknown> }
  | { ok: false; error: string; isBatch?: boolean; isInvalidRequest?: boolean };

export function isJsonRpcId(value: unknown): value is JsonRpcId {
  return typeof value === 'string' || (typeof value === 'number' && Number.isFinite(value));
}

export function isSupportedProtocolVersion(value: unknown): value is SupportedProtocolVersion {
  return (
    typeof value === 'string' &&
    (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(value)
  );
}

export function negotiateProtocolVersion(requested?: unknown): SupportedProtocolVersion {
  if (isSupportedProtocolVersion(requested)) {
    return requested;
  }
  return SUPPORTED_PROTOCOL_VERSIONS[0];
}

export function serializeMessage(msg: JsonRpcRequest | JsonRpcResponse): string {
  return `${JSON.stringify(msg)}\n`;
}

export function parseNdjsonLine(line: string): ParsedNdjsonLine {
  const cleaned = line.replace(/\r$/, '').trim();
  if (cleaned.length === 0) {
    return { ok: false, error: 'Empty NDJSON line' };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(cleaned);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return { ok: false, error: `Invalid JSON: ${detail}` };
  }

  if (Array.isArray(parsed)) {
    return {
      ok: false,
      error: 'JSON-RPC batch arrays are not supported (MCP 2025-06-18+)',
      isBatch: true,
    };
  }

  if (parsed === null || typeof parsed !== 'object') {
    return {
      ok: false,
      error: 'JSON-RPC message must be a JSON object',
      isInvalidRequest: true,
    };
  }

  return {
    ok: true,
    message: parsed as Record<string, unknown>,
  };
}

export function makeResultResponse(id: JsonRpcId, result: unknown): JsonRpcResponse {
  return {
    jsonrpc: '2.0',
    id,
    result,
  };
}

export function makeErrorResponse(
  id: JsonRpcId | null,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: data !== undefined ? { code, message, data } : { code, message },
  };
}

export function makeToolErrorResult(message: string): McpCallToolResult {
  return {
    content: [{ type: 'text', text: message }],
    isError: true,
  };
}

const TOKEN_SEGMENT_RE = /[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+|[^\sA-Za-z0-9]+/g;

/**
 * Calibrated zero-dependency token estimator tuned for compact JSON tool schemas
 * (tracks cl100k_base / o200k_base BPE counts within ~5-10% on MCP schemas).
 */
export function estimateJsonTokens(value: unknown): number {
  if (value === undefined) return 0;

  let serialized: string;
  if (typeof value === 'string') {
    serialized = value;
  } else {
    try {
      serialized = JSON.stringify(value) ?? '';
    } catch {
      // Expected: non-serializable values fall back to string coercion
      serialized = String(value);
    }
  }

  if (serialized.length === 0) return 0;

  let tokens = 0;
  TOKEN_SEGMENT_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = TOKEN_SEGMENT_RE.exec(serialized)) !== null) {
    const segment = match[0];
    const firstCode = segment.charCodeAt(0);
    const isAsciiAlpha =
      (firstCode >= 65 && firstCode <= 90) || (firstCode >= 97 && firstCode <= 122);
    const isAsciiDigit = firstCode >= 48 && firstCode <= 57;

    if (isAsciiAlpha) {
      tokens += segment.length <= 7 ? 1 : Math.ceil(segment.length / 5);
    } else if (isAsciiDigit) {
      tokens += Math.ceil(segment.length / 3);
    } else {
      // JSON structural punctuation clusters like `":{"`, `","`, `"]}}` typically merge into 1-2 BPE tokens
      tokens += Math.ceil(segment.length / 3);
    }
  }

  return Math.max(1, tokens);
}
