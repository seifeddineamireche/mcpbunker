import { createInterface } from 'node:readline';

// `wait` never answers on its own. `state` tells which calls are still running and which were cancelled.
const tools = ['wait', 'state'].map((name) => ({
  name,
  description: `Test tool ${name}.`,
  inputSchema: { type: 'object', properties: {} },
}));
const running = new Set();
const cancelled = [];

const send = (message) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);

createInterface({ input: process.stdin, crlfDelay: Infinity }).on('line', (line) => {
  if (!line.trim()) return;
  const req = JSON.parse(line);
  if (req.method === 'notifications/cancelled') {
    cancelled.push(running.delete(req.params.requestId) ? 'the running call' : 'another request');
  } else if (req.method === 'initialize') {
    send({
      id: req.id,
      result: {
        protocolVersion: req.params.protocolVersion,
        capabilities: { tools: {} },
        serverInfo: { name: 'slow', version: '1.0.0' },
      },
    });
  } else if (req.method === 'tools/list') {
    send({ id: req.id, result: { tools } });
  } else if (req.method === 'tools/call' && req.params.name === 'wait') {
    running.add(req.id);
  } else if (req.method === 'tools/call') {
    const text = JSON.stringify({ running: running.size, cancelled });
    send({ id: req.id, result: { content: [{ type: 'text', text }] } });
  }
});
