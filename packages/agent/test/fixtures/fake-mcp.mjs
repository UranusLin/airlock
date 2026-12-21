// A stand-in for the BNB Chain MCP server (tests only): newline JSON-RPC on
// stdio. Tools listed in FAKE_FAIL_ONCE answer an error the first time;
// FAKE_HANG makes one tool never answer. Tools listed in FAKE_STATUS_ERROR
// answer, every time, the way @bnb-chain/mcp 1.6.0 reports a failed
// operation: an ordinary (not isError) result whose text is JSON with
// `"status": "error"`. get_chain_info reports the chain id of the network
// asked for, and whether the server saw a key; gnfd_get_account_balance
// reports FAKE_GNFD_BALANCE (default "0"). FAKE_DELAY_MS delays every tool
// answer; FAKE_CALLS_FILE gets one line per tool call.
import { appendFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const failOnce = new Set((process.env.FAKE_FAIL_ONCE ?? '').split(',').filter(Boolean));
const hang = process.env.FAKE_HANG ?? '';
const statusError = new Set((process.env.FAKE_STATUS_ERROR ?? '').split(',').filter(Boolean));
const calls = process.env.FAKE_CALLS_FILE ?? '';
const ids = { 'bsc-testnet': 97, 'opbnb-testnet': 5611 };
const send = (m) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...m })}\n`);
createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize')
    return send({ id: m.id, result: { protocolVersion: '2025-03-26', serverInfo: { name: 'fake', version: '0' }, capabilities: {} } });
  if (m.method !== 'tools/call') return;
  const { name, arguments: a } = m.params;
  if (calls) appendFileSync(calls, `${name}\n`);
  const delay = Number(process.env.FAKE_DELAY_MS ?? 0);
  if (delay > 0) return void setTimeout(() => answer(m, name, a), delay);
  answer(m, name, a);
});

function answer(m, name, a) {
  if (name === hang) return;
  if (statusError.has(name))
    return send({
      id: m.id,
      result: {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ status: 'error', message: `Create file operation failed: Error: Cannot find module '/x/sub-worker.js'` }, null, 2),
          },
        ],
      },
    });
  if (failOnce.has(name)) {
    failOnce.delete(name);
    return send({ id: m.id, result: { content: [{ type: 'text', text: process.env.FAKE_FAIL_TEXT ?? 'Error fetching: HTTP request failed.' }] } });
  }
  const key = Boolean(process.env.PRIVATE_KEY || process.env.AIRLOCK_AGENT_PK);
  const text =
    name === 'get_chain_info'
      ? JSON.stringify({ chainId: ids[a.network] ?? 0, keySeen: key })
      : name === 'gnfd_get_account_balance'
        ? JSON.stringify({ denom: 'BNB', amount: process.env.FAKE_GNFD_BALANCE ?? '0' }, null, 2)
        : JSON.stringify({ tool: name, network: a.network ?? null, keySeen: key });
  send({ id: m.id, result: { content: [{ type: 'text', text }] } });
}
