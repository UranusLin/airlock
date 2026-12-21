// A stand-in for the BNB Chain MCP server (tests only): newline JSON-RPC on
// stdio. Tools listed in FAKE_FAIL_ONCE answer an error the first time;
// FAKE_HANG makes one tool never answer. get_chain_info reports the chain
// id of the network asked for, and whether the server saw a key.
import { createInterface } from 'node:readline';

const failOnce = new Set((process.env.FAKE_FAIL_ONCE ?? '').split(',').filter(Boolean));
const hang = process.env.FAKE_HANG ?? '';
const ids = { 'bsc-testnet': 97, 'opbnb-testnet': 5611 };
const send = (m) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...m })}\n`);
createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize')
    return send({ id: m.id, result: { protocolVersion: '2025-03-26', serverInfo: { name: 'fake', version: '0' }, capabilities: {} } });
  if (m.method !== 'tools/call') return;
  const { name, arguments: a } = m.params;
  if (name === hang) return;
  if (failOnce.has(name)) {
    failOnce.delete(name);
    return send({ id: m.id, result: { content: [{ type: 'text', text: process.env.FAKE_FAIL_TEXT ?? 'Error fetching: HTTP request failed.' }] } });
  }
  const key = Boolean(process.env.PRIVATE_KEY || process.env.AIRLOCK_AGENT_PK);
  const text =
    name === 'get_chain_info'
      ? JSON.stringify({ chainId: ids[a.network] ?? 0, keySeen: key })
      : JSON.stringify({ tool: name, network: a.network ?? null, keySeen: key });
  send({ id: m.id, result: { content: [{ type: 'text', text }] } });
});
