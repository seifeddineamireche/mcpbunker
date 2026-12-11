import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { LazySchemaRouter } from '../src/mcp/lazy-router.js';

describe('LazySchemaRouter', () => {
  it('compresses 25 upstream tools into 3 meta-tools with >70% token savings and routes search/describe/call', () => {
    const router = new LazySchemaRouter({
      enabled: true,
      thresholdTools: 6,
      maxDescriptionChars: 120,
    });

    const tools = Array.from({ length: 25 }, (_, idx) => ({
      serverName: idx < 12 ? 'postgres' : 'github',
      upstreamName: idx === 0 ? 'query_database' : `operation_${idx}`,
      definition: {
        name: idx === 0 ? 'query_database' : `operation_${idx}`,
        description:
          idx === 0
            ? 'Execute a read-only SQL query against the primary PostgreSQL database and return structured JSON rows.'
            : `Perform detailed cloud workflow operation #${idx} across repositories, pull requests, issues, and deployment pipelines.`,
        inputSchema: {
          type: 'object',
          properties: {
            query: { type: 'string', description: 'Primary input expression or SQL query string' },
            limit: { type: 'number', description: 'Maximum number of rows or items to return' },
            offset: { type: 'number', description: 'Pagination offset for large result sets' },
          },
          required: ['query'],
        },
      },
    }));

    router.setTools(tools);

    assert.equal(router.isLazyActive(), true);
    const exposed = router.getExposedTools();
    assert.equal(exposed.length, 3);
    assert.deepEqual(
      exposed.map((t) => t.name),
      ['bunker_search_tools', 'bunker_describe_tool', 'bunker_call_tool'],
    );

    const savings = router.getTokenSavings();
    assert.equal(savings.upstreamToolCount, 25);
    assert.equal(savings.exposedToolCount, 3);
    assert.ok(savings.savedPercent >= 70, `Expected >=70% savings, got ${savings.savedPercent}%`);

    const searchRes = router.handleMetaTool('bunker_search_tools', { query: 'postgres sql query', limit: 3 });
    assert.equal(searchRes.handled, true);
    assert.ok('result' in searchRes);
    assert.ok((searchRes.result.content[0]?.text ?? '').includes('postgres__query_database'));

    const descRes = router.handleMetaTool('bunker_describe_tool', { name: 'postgres__query_database' });
    assert.equal(descRes.handled, true);
    assert.ok('result' in descRes);
    assert.ok((descRes.result.content[0]?.text ?? '').includes('inputSchema'));

    const callRes = router.handleMetaTool('bunker_call_tool', {
      name: 'postgres__query_database',
      arguments: { query: 'SELECT 1' },
    });
    assert.equal(callRes.handled, true);
    assert.ok('forwardCall' in callRes);
    assert.equal(callRes.forwardCall.toolName, 'postgres__query_database');
  });
});
