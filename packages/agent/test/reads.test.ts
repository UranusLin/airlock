// mcp-reads against a stand-in MCP server: every planned call is made, a
// failed answer is a recorded failed try (then tried again), a wrong chain id
// fails the call, and the server never sees a key.

import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { CHAINS } from '../box/chains.ts';
import { loadKey } from '../box/key.ts';
import { judgeToolResult } from '../box/mcp.ts';
import { MCP_ATTEMPTS, mcpReads, plannedCalls } from '../box/reads.ts';
import type { AgentCtx } from '../box/steps.ts';

const KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const FAKE = { cmd: process.execPath, args: [join(__dirname, 'fixtures', 'fake-mcp.mjs')] };
const quick = { now: () => Date.now(), sleep: async () => {} };

function ctx(env: Record<string, string>, over: Partial<AgentCtx> = {}): AgentCtx {
  return {
    chains: CHAINS,
    signer: null,
    clock: quick,
    reportPath: null,
    artifacts: { anchor: { abi: [], bytecode: '0x', deployed: {} }, token: { abi: [], bytecode: '0x', deployed: {} } },
    say: () => {},
    mcp: FAKE,
    env: { PATH: process.env['PATH'] ?? '', ...env },
    ...over,
  };
}

describe('mcp-reads', () => {
  it('makes every planned call on 97, 5611 and Greenfield testnet', async () => {
    const o = await mcpReads(ctx({}));
    expect(o.status).toBe('ok');
    const names = o.calls.map((c) => `${c.name}@${String(c.chain)}`);
    expect(names[0]).toBe('initialize@null');
    expect(o.calls).toHaveLength(1 + plannedCalls(ctx({})).length);
    expect(new Set(o.calls.slice(1).map((c) => c.chain))).toEqual(new Set([97, 5611, 'greenfield_5600-1']));
    expect(names).toContain('gnfd_get_all_sps@greenfield_5600-1');
  });

  it('an error answer is a failed try, recorded, and the call is tried again', async () => {
    const o = await mcpReads(ctx({ FAKE_FAIL_ONCE: 'get_latest_block' }));
    expect(o.status).toBe('ok');
    const c = o.calls.find((x) => x.name === 'get_latest_block')!;
    expect(c.attempts.map((a) => a.ok)).toEqual([false, true]);
    expect(c.attempts[0]?.error).toMatch(/HTTP request failed/);
  });

  it("the server's own timeout answer counts as a timed-out try", async () => {
    const o = await mcpReads(ctx({ FAKE_FAIL_ONCE: 'read_contract', FAKE_FAIL_TEXT: 'Error fetching: The request took too long to respond.' }));
    const c = o.calls.find((x) => x.name.startsWith('read_contract'))!;
    expect(c.attempts[0]).toMatchObject({ ok: false, timeout: true });
  });

  it('balance reads pass privateKey "" (the 1.6.0 schema requires the field) and the address', () => {
    const p = plannedCalls(ctx({})).filter((x) => x.tool === 'get_native_balance');
    expect(p).toHaveLength(2);
    for (const x of p) expect(x.args).toMatchObject({ privateKey: '', address: '0x8004A818BFB912233c491871b3d84c89A494BD9e' });
  });

  it('the MCP server is started without the key, even when the agent has one', async () => {
    const env = { AIRLOCK_AGENT_PK: KEY, PRIVATE_KEY: KEY };
    const signer = loadKey(env);
    const o = await mcpReads(ctx(env, { signer, env: { PATH: process.env['PATH'] ?? '', AIRLOCK_AGENT_PK: KEY, PRIVATE_KEY: KEY } }));
    expect(o.status).toBe('ok');
    expect(JSON.stringify(o)).toContain('"keySeen":false');
    expect(JSON.stringify(o)).not.toContain('"keySeen":true');
    expect(JSON.stringify(o).toLowerCase()).not.toContain(KEY.slice(2));
  });
});

describe('what counts as a failed tool call', () => {
  it('a result whose JSON says status "error" is a failed try, though the server did not set isError (@bnb-chain/mcp 1.6.0)', async () => {
    const o = await mcpReads(ctx({ FAKE_STATUS_ERROR: 'gnfd_get_all_sps' }));
    expect(o.status).toBe('failed');
    const c = o.calls.find((x) => x.name === 'gnfd_get_all_sps')!;
    expect(c.ok).toBe(false);
    expect(c.attempts.every((a) => !a.ok)).toBe(true);
    expect(c.attempts[0]?.error).toMatch(/Cannot find module/);
    expect(c.result).toBeUndefined();
  });

  it('judgeToolResult: error text, isError, and a JSON status "error" or "failed" fail; a JSON answer that merely mentions an error does not', () => {
    expect(judgeToolResult({ content: [{ type: 'text', text: 'Error fetching: x' }] }).isError).toBe(true);
    expect(judgeToolResult({ content: [{ type: 'text', text: '{"a":1}' }], isError: true }).isError).toBe(true);
    expect(judgeToolResult({ content: [{ type: 'text', text: '{\n  "status": "error",\n  "message": "m"\n}' }] }).isError).toBe(true);
    expect(judgeToolResult({ content: [{ type: 'text', text: '{"status":"failed"}' }] }).isError).toBe(true);
    expect(judgeToolResult({ content: [{ type: 'text', text: '{"status":"success","data":{"note":"error"}}' }] }).isError).toBe(false);
    expect(judgeToolResult({ content: [{ type: 'text', text: '{"number":"1"}' }] }).isError).toBe(false);
    expect(judgeToolResult({ content: [{ type: 'text', text: '[{"status":"error"}]' }] }).isError).toBe(false);
  });
});

describe('patience within a budget', () => {
  it('the calls run side by side, each with its own tries, so one slow call does not hold up the rest', async () => {
    const t = Date.now();
    const o = await mcpReads(ctx({ FAKE_DELAY_MS: '300' }));
    expect(o.status).toBe('ok');
    // Ten calls answered after 300 ms each: one after another would take 3 s.
    expect(Date.now() - t).toBeLessThan(2000);
    expect(o.calls.slice(1).map((c) => c.name)).toEqual(plannedCalls(ctx({})).map((p) => p.name));
  });

  it('a call that keeps failing is tried up to MCP_ATTEMPTS times, and no try starts after the step deadline (recorded as stopped)', async () => {
    const all = await mcpReads(ctx({ FAKE_STATUS_ERROR: 'gnfd_get_all_sps' }));
    expect(all.calls.find((x) => x.name === 'gnfd_get_all_sps')?.attempts).toHaveLength(MCP_ATTEMPTS);
    expect(MCP_ATTEMPTS).toBeGreaterThanOrEqual(4);
    // The deadline falls after the first try and before the next could start (the first pause is 2 s).
    const o = await mcpReads(ctx({ FAKE_STATUS_ERROR: 'gnfd_get_all_sps' }, { deadline: Date.now() + 1000 }));
    const c = o.calls.find((x) => x.name === 'gnfd_get_all_sps')!;
    expect(c.attempts).toHaveLength(1);
    expect(c.stopped).toMatch(/time budget/);
    expect(o.reason).toMatch(/gnfd_get_all_sps/);
    // A step whose budget is spent starts no new call: none of its reads is tried.
    const late = await mcpReads(ctx({}, { deadline: Date.now() - 1 }));
    expect(late.calls.slice(1).every((c) => c.attempts.length === 0 && /time budget/.test(c.stopped ?? ''))).toBe(true);
    expect(late.status).toBe('failed');
  });
});
