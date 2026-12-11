import type {
  LazySchemaConfig,
  McpCallToolResult,
  McpToolDefinition,
  TokenSavingsStats,
} from '../types.js';
import { estimateJsonTokens, makeToolErrorResult } from './protocol.js';

export const META_TOOL_NAMES = {
  SEARCH: 'bunker_search_tools',
  DESCRIBE: 'bunker_describe_tool',
  CALL: 'bunker_call_tool',
} as const;

const META_TOOL_NAME_SET = new Set<string>(Object.values(META_TOOL_NAMES));

export interface RegisteredTool {
  qualifiedName: string;
  serverName: string;
  upstreamName: string;
  definition: McpToolDefinition;
  blockedReason?: string;
  staticallyDenied?: boolean;
}

export interface ToolRegistrationInput {
  serverName: string;
  definition: McpToolDefinition;
  blockedReason?: string;
  staticallyDenied?: boolean;
}

export type MetaToolDispatchResult =
  | { handled: false }
  | { handled: true; result: McpCallToolResult }
  | { handled: true; forwardCall: { toolName: string; args: Record<string, unknown> } };

const META_TOOLS: readonly McpToolDefinition[] = [
  {
    name: META_TOOL_NAMES.SEARCH,
    description: 'Search MCP tools by keyword; returns matching tool names and brief summaries.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Keywords or "" to list tools' },
        limit: { type: 'integer', minimum: 1, maximum: 50, description: 'Max results (default 10)' },
      },
      required: ['query'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
    },
  },
  {
    name: META_TOOL_NAMES.DESCRIBE,
    description: 'Return full JSON inputSchema and annotations for one MCP tool.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Tool name from bunker_search_tools' },
      },
      required: ['name'],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
    },
  },
  {
    name: META_TOOL_NAMES.CALL,
    description: 'Invoke a discovered MCP tool through policy and secret-vault checks.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Tool name to invoke' },
        arguments: { type: 'object', description: 'JSON arguments for the tool' },
      },
      required: ['name'],
      additionalProperties: false,
    },
    annotations: {
      openWorldHint: true,
    },
  },
];

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function splitIdentifierTokens(value: string): string[] {
  return value
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((token) => token.length > 0);
}

function extractSchemaPropertyNames(
  schema: Record<string, unknown>,
  maxDepth = 4,
  maxKeys = 100,
): { all: string[]; topLevel: string[]; required: string[] } {
  const all = new Set<string>();
  const topLevel: string[] = [];
  const required: string[] = [];

  if (Array.isArray(schema['required'])) {
    for (const req of schema['required']) {
      if (typeof req === 'string') required.push(req);
    }
  }

  const visit = (node: unknown, depth: number, isRoot: boolean): void => {
    if (depth > maxDepth || all.size >= maxKeys || !isPlainObject(node)) return;

    if (isPlainObject(node['properties'])) {
      for (const [key, propSchema] of Object.entries(node['properties'])) {
        if (all.size >= maxKeys) break;
        all.add(key);
        if (isRoot) topLevel.push(key);
        visit(propSchema, depth + 1, false);
      }
    }

    if (isPlainObject(node['items'])) {
      visit(node['items'], depth + 1, false);
    }

    for (const combinator of ['anyOf', 'oneOf', 'allOf'] as const) {
      const list = node[combinator];
      if (Array.isArray(list)) {
        for (const sub of list) {
          visit(sub, depth + 1, false);
        }
      }
    }
  };

  visit(schema, 0, true);
  return { all: [...all], topLevel, required };
}

function truncateText(text: string | undefined, maxChars: number): string {
  if (!text) return '';
  const normalized = text.replace(/\s+/g, ' ').trim();
  if (normalized.length <= maxChars) return normalized;
  return `${normalized.slice(0, Math.max(1, maxChars - 1)).trimEnd()}…`;
}

interface IndexedTool {
  tool: RegisteredTool;
  qualifiedLower: string;
  upstreamLower: string;
  serverLower: string;
  nameTokens: Set<string>;
  descriptionLower: string;
  descriptionTokens: Set<string>;
  schemaPropsLower: string[];
  schemaPropTokens: Set<string>;
  topLevelProps: string[];
  requiredProps: string[];
}

export class LazySchemaRouter {
  private readonly config: LazySchemaConfig;
  private registeredTools: RegisteredTool[] = [];
  private activeTools: RegisteredTool[] = [];
  private indexedActiveTools: IndexedTool[] = [];
  private byQualifiedName = new Map<string, RegisteredTool>();
  private byServerAndUpstream = new Map<string, RegisteredTool>();
  private byUpstreamName = new Map<string, RegisteredTool[]>();
  private rawEntriesByServer = new Map<string, ToolRegistrationInput[]>();
  private configuredServerCount = 0;

  constructor(config: LazySchemaConfig) {
    this.config = { ...config };
  }

  public setTools(entries: ToolRegistrationInput[], totalServers?: number): void {
    this.rawEntriesByServer.clear();
    for (const entry of entries) {
      const list = this.rawEntriesByServer.get(entry.serverName);
      if (list) {
        list.push(entry);
      } else {
        this.rawEntriesByServer.set(entry.serverName, [entry]);
      }
    }
    this.configuredServerCount = totalServers ?? this.rawEntriesByServer.size;
    this.rebuildIndex(entries, this.configuredServerCount);
  }

  public registerServerTools(
    serverName: string,
    tools: Array<
      | McpToolDefinition
      | { definition: McpToolDefinition; blockedReason?: string; staticallyDenied?: boolean }
    >,
    totalServers?: number,
  ): void {
    const normalized: ToolRegistrationInput[] = tools.map((item) => {
      if ('definition' in item) {
        return {
          serverName,
          definition: item.definition,
          blockedReason: item.blockedReason,
          staticallyDenied: item.staticallyDenied,
        };
      }
      return {
        serverName,
        definition: item,
      };
    });

    this.rawEntriesByServer.set(serverName, normalized);
    if (totalServers !== undefined) {
      this.configuredServerCount = totalServers;
    }

    const allEntries: ToolRegistrationInput[] = [];
    for (const list of this.rawEntriesByServer.values()) {
      allEntries.push(...list);
    }
    const effectiveCount = Math.max(this.configuredServerCount, this.rawEntriesByServer.size);
    this.rebuildIndex(allEntries, effectiveCount);
  }

  public isLazyActive(): boolean {
    return this.config.enabled && this.activeTools.length >= this.config.thresholdTools;
  }

  public isMetaTool(name: string): boolean {
    return META_TOOL_NAME_SET.has(name);
  }

  public getRegisteredTools(): RegisteredTool[] {
    return [...this.registeredTools];
  }

  public getActiveTools(): RegisteredTool[] {
    return [...this.activeTools];
  }

  public resolveTool(name: string): RegisteredTool | undefined {
    // Upstream tools can never shadow MCPBunker's reserved meta-tool names
    if (META_TOOL_NAME_SET.has(name)) {
      return undefined;
    }

    const direct = this.byQualifiedName.get(name);
    if (direct) return direct;

    const qualifiedFallback = this.byServerAndUpstream.get(name);
    if (qualifiedFallback) return qualifiedFallback;

    const matchingUpstream = this.byUpstreamName.get(name);
    if (matchingUpstream && matchingUpstream.length === 1) {
      return matchingUpstream[0];
    }

    return undefined;
  }

  public getExposedTools(): McpToolDefinition[] {
    if (this.isLazyActive()) {
      return META_TOOLS.map((tool) => ({
        ...tool,
        inputSchema: { ...tool.inputSchema },
        annotations: tool.annotations ? { ...tool.annotations } : undefined,
      }));
    }

    return this.activeTools.map((tool) => ({
      ...tool.definition,
      name: tool.qualifiedName,
    }));
  }

  public handleMetaTool(name: string, args: Record<string, unknown>): MetaToolDispatchResult {
    if (!this.isMetaTool(name)) {
      return { handled: false };
    }

    switch (name) {
      case META_TOOL_NAMES.SEARCH:
        return { handled: true, result: this.handleSearchTools(args) };
      case META_TOOL_NAMES.DESCRIBE:
        return { handled: true, result: this.handleDescribeTool(args) };
      case META_TOOL_NAMES.CALL:
        return this.handleCallTool(args);
      default:
        return { handled: false };
    }
  }

  public getTokenSavings(): TokenSavingsStats {
    const allUpstreamToolDefinitions = this.activeTools.map((t) => ({
      ...t.definition,
      name: t.qualifiedName,
    }));
    const exposedTools = this.getExposedTools();
    const lazyActive = this.isLazyActive();

    const rawSchemaTokens = estimateJsonTokens(allUpstreamToolDefinitions);
    const exposedSchemaTokens = estimateJsonTokens(exposedTools);
    const savedTokens = Math.max(0, rawSchemaTokens - exposedSchemaTokens);
    const savedPercent =
      rawSchemaTokens > 0 ? Number(((savedTokens / rawSchemaTokens) * 100).toFixed(1)) : 0;

    return {
      upstreamToolCount: this.activeTools.length,
      exposedToolCount: exposedTools.length,
      rawSchemaTokens,
      exposedSchemaTokens,
      savedTokens,
      savedPercent,
      lazyActive,
    };
  }

  private rebuildIndex(entries: ToolRegistrationInput[], totalServers: number): void {
    const serverSet = new Set<string>();
    const upstreamNameCounts = new Map<string, number>();

    for (const entry of entries) {
      serverSet.add(entry.serverName);
      const count = upstreamNameCounts.get(entry.definition.name) ?? 0;
      upstreamNameCounts.set(entry.definition.name, count + 1);
    }

    const multiServer = Math.max(totalServers, serverSet.size) > 1;
    const usedNames = new Set<string>();

    this.registeredTools = [];
    this.activeTools = [];
    this.indexedActiveTools = [];
    this.byQualifiedName.clear();
    this.byServerAndUpstream.clear();
    this.byUpstreamName.clear();

    for (const entry of entries) {
      const upstreamName = entry.definition.name;
      const hasCollision = (upstreamNameCounts.get(upstreamName) ?? 0) > 1;
      const collidesWithMeta = META_TOOL_NAME_SET.has(upstreamName);
      let candidate =
        multiServer || hasCollision || collidesWithMeta
          ? `${entry.serverName}__${upstreamName}`
          : upstreamName;

      if (usedNames.has(candidate) || META_TOOL_NAME_SET.has(candidate)) {
        let suffix = 2;
        while (
          usedNames.has(`${candidate}_${suffix}`) ||
          META_TOOL_NAME_SET.has(`${candidate}_${suffix}`)
        ) {
          suffix += 1;
        }
        candidate = `${candidate}_${suffix}`;
      }
      usedNames.add(candidate);

      const registered: RegisteredTool = {
        qualifiedName: candidate,
        serverName: entry.serverName,
        upstreamName,
        definition: entry.definition,
        blockedReason: entry.blockedReason,
        staticallyDenied: entry.staticallyDenied,
      };

      this.registeredTools.push(registered);
      this.byQualifiedName.set(registered.qualifiedName, registered);
      this.byServerAndUpstream.set(`${registered.serverName}__${registered.upstreamName}`, registered);

      const existingList = this.byUpstreamName.get(upstreamName);
      if (existingList) {
        existingList.push(registered);
      } else {
        this.byUpstreamName.set(upstreamName, [registered]);
      }

      if (!registered.blockedReason && !registered.staticallyDenied) {
        this.activeTools.push(registered);
        this.indexedActiveTools.push(this.buildIndexedTool(registered));
      }
    }
  }

  private buildIndexedTool(tool: RegisteredTool): IndexedTool {
    const schemaInfo = extractSchemaPropertyNames(tool.definition.inputSchema);
    const titleAndDesc = [tool.definition.title ?? '', tool.definition.description ?? '']
      .filter((s) => s.length > 0)
      .join(' ');

    const nameTokens = new Set<string>([
      ...splitIdentifierTokens(tool.qualifiedName),
      ...splitIdentifierTokens(tool.upstreamName),
    ]);

    const schemaPropTokens = new Set<string>();
    const schemaPropsLower: string[] = [];
    for (const prop of schemaInfo.all) {
      schemaPropsLower.push(prop.toLowerCase());
      for (const token of splitIdentifierTokens(prop)) {
        schemaPropTokens.add(token);
      }
    }

    return {
      tool,
      qualifiedLower: tool.qualifiedName.toLowerCase(),
      upstreamLower: tool.upstreamName.toLowerCase(),
      serverLower: tool.serverName.toLowerCase(),
      nameTokens,
      descriptionLower: titleAndDesc.toLowerCase(),
      descriptionTokens: new Set(splitIdentifierTokens(titleAndDesc)),
      schemaPropsLower,
      schemaPropTokens,
      topLevelProps: schemaInfo.topLevel,
      requiredProps: schemaInfo.required,
    };
  }

  private handleSearchTools(args: Record<string, unknown>): McpCallToolResult {
    const rawQuery = args['query'];
    if (typeof rawQuery !== 'string') {
      return makeToolErrorResult('Invalid argument: "query" must be a string.');
    }

    let limit = 10;
    if (args['limit'] !== undefined) {
      if (typeof args['limit'] !== 'number' || !Number.isFinite(args['limit']) || args['limit'] < 1) {
        return makeToolErrorResult('Invalid argument: "limit" must be a positive number.');
      }
      limit = Math.min(Math.floor(args['limit']), 50);
    }

    const trimmedQuery = rawQuery.trim().toLowerCase();
    let ranked: IndexedTool[];

    if (trimmedQuery.length === 0 || trimmedQuery === '*') {
      ranked = [...this.indexedActiveTools].sort((a, b) =>
        a.tool.qualifiedName.localeCompare(b.tool.qualifiedName),
      );
    } else {
      const queryTokens = splitIdentifierTokens(trimmedQuery);
      const scored: Array<{ item: IndexedTool; score: number }> = [];

      for (const item of this.indexedActiveTools) {
        const score = this.scoreTool(item, trimmedQuery, queryTokens);
        if (score > 0) {
          scored.push({ item, score });
        }
      }

      scored.sort((a, b) => {
        if (b.score !== a.score) return b.score - a.score;
        return a.item.tool.qualifiedName.localeCompare(b.item.tool.qualifiedName);
      });

      ranked = scored.map((entry) => entry.item);
    }

    const selected = ranked.slice(0, limit).map((item) => ({
      name: item.tool.qualifiedName,
      server: item.tool.serverName,
      description: truncateText(item.tool.definition.description, this.config.maxDescriptionChars),
      params: item.topLevelProps,
      required: item.requiredProps,
      ...(item.tool.definition.annotations
        ? { annotations: item.tool.definition.annotations }
        : {}),
    }));

    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify({
            totalTools: this.activeTools.length,
            returned: selected.length,
            tools: selected,
          }),
        },
      ],
    };
  }

  private scoreTool(item: IndexedTool, fullQuery: string, tokens: string[]): number {
    let score = 0;

    if (item.qualifiedLower === fullQuery || item.upstreamLower === fullQuery) {
      score += 120;
    } else if (
      item.qualifiedLower.startsWith(fullQuery) ||
      item.upstreamLower.startsWith(fullQuery)
    ) {
      score += 65;
    } else if (
      item.qualifiedLower.includes(fullQuery) ||
      item.upstreamLower.includes(fullQuery)
    ) {
      score += 45;
    }

    if (item.serverLower === fullQuery) {
      score += 30;
    }

    let matchedTokenCount = 0;
    for (const token of tokens) {
      let tokenScore = 0;

      if (item.nameTokens.has(token)) {
        tokenScore += 28;
      } else if (item.qualifiedLower.includes(token) || item.upstreamLower.includes(token)) {
        tokenScore += 16;
      }

      if (item.serverLower === token) {
        tokenScore += 15;
      } else if (item.serverLower.includes(token)) {
        tokenScore += 9;
      }

      if (item.schemaPropTokens.has(token)) {
        tokenScore += 14;
      } else if (item.schemaPropsLower.some((prop) => prop.includes(token))) {
        tokenScore += 8;
      }

      if (item.descriptionTokens.has(token)) {
        tokenScore += 9;
      } else if (item.descriptionLower.includes(token)) {
        tokenScore += 4;
      }

      if (tokenScore > 0) {
        matchedTokenCount += 1;
        score += tokenScore;
      }
    }

    if (tokens.length > 1 && matchedTokenCount === tokens.length) {
      score += 25;
    }

    return score;
  }

  private handleDescribeTool(args: Record<string, unknown>): McpCallToolResult {
    const rawName = args['name'];
    if (typeof rawName !== 'string' || rawName.trim().length === 0) {
      return makeToolErrorResult('Invalid argument: "name" must be a non-empty string.');
    }

    const tool = this.resolveTool(rawName.trim());
    if (!tool) {
      return makeToolErrorResult(
        `Unknown tool "${rawName}". Call ${META_TOOL_NAMES.SEARCH} to discover available tools.`,
      );
    }

    if (tool.blockedReason) {
      return makeToolErrorResult(
        `Tool "${tool.qualifiedName}" is quarantined and unavailable: ${tool.blockedReason}`,
      );
    }

    if (tool.staticallyDenied) {
      return makeToolErrorResult(
        `Tool "${tool.qualifiedName}" is denied by policy and unavailable.`,
      );
    }

    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify({
            name: tool.qualifiedName,
            server: tool.serverName,
            upstreamName: tool.upstreamName,
            ...(tool.definition.title ? { title: tool.definition.title } : {}),
            ...(tool.definition.description ? { description: tool.definition.description } : {}),
            inputSchema: tool.definition.inputSchema,
            ...(tool.definition.outputSchema ? { outputSchema: tool.definition.outputSchema } : {}),
            ...(tool.definition.annotations ? { annotations: tool.definition.annotations } : {}),
          }),
        },
      ],
    };
  }

  private handleCallTool(args: Record<string, unknown>): MetaToolDispatchResult {
    const rawName = args['name'];
    if (typeof rawName !== 'string' || rawName.trim().length === 0) {
      return {
        handled: true,
        result: makeToolErrorResult('Invalid argument: "name" must be a non-empty string.'),
      };
    }

    const toolName = rawName.trim();
    if (this.isMetaTool(toolName)) {
      return {
        handled: true,
        result: makeToolErrorResult(
          `Meta-tool "${toolName}" cannot be invoked recursively via ${META_TOOL_NAMES.CALL}.`,
        ),
      };
    }

    const rawArgs = args['arguments'];
    if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
      return {
        handled: true,
        result: makeToolErrorResult('Invalid argument: "arguments" must be a JSON object.'),
      };
    }

    return {
      handled: true,
      forwardCall: {
        toolName,
        args: rawArgs ?? {},
      },
    };
  }
}
