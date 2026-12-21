// mcp-reads: chain state read through the unmodified BNB Chain MCP server
// (@bnb-chain/mcp 1.6.0) started as a child process over stdio, exactly as
// an MCP host would. Its RPC endpoints are hardcoded (no override exists in
// 1.6.0), so they are the ones its users get: BSC testnet
// data-seed-prebsc-1-s1.binance.org:8545, opBNB testnet
// opbnb-testnet-rpc.bnbchain.org, Greenfield testnet's full node. No key is
// given to the server: `privateKey: ""` makes its balance tool read the
// address passed instead (1.6.0's schema requires the field).

import { READ_PAUSES_MS, stoppedNote, tryAttempts } from './attempts.ts';
import type { Attempted } from './attempts.ts';
import { childEnv } from './key.ts';
import { MCP_DEFAULT, MCP_PACKAGE, McpClient } from './mcp.ts';
import type { ToolResult } from './mcp.ts';
import { hostOf } from './steps.ts';
import type { AgentCtx, Call, StepOutcome } from './steps.ts';

/** The ERC-8004 Identity Registry the SDK and the MCP server use on BSC testnet. */
export const IDENTITY_REGISTRY_97 = '0x8004A818BFB912233c491871b3d84c89A494BD9e';
/** The OP-stack wrapped-native predeploy (WBNB on opBNB). */
export const WBNB_5611 = '0x4200000000000000000000000000000000000006';

const ERC721_NAME = [{ type: 'function', name: 'name', stateMutability: 'view', inputs: [], outputs: [{ name: '', type: 'string' }] }];
const ERC20_SYMBOL = [{ type: 'function', name: 'symbol', stateMutability: 'view', inputs: [], outputs: [{ name: '', type: 'string' }] }];

/**
 * Up to four tries per read, with the growing pauses of every read
 * (attempts.ts), within the step's time budget. One try may take 90 s: in run
 * 20261221-195149 the server's own timeout answered at about 41 s, and calls
 * that succeeded took up to 56.1 s (42.7, 43.0, 40.4 s for others), so the
 * 60 s limit of that run left little margin, the less so with the calls side
 * by side.
 */
export const MCP_ATTEMPTS = 4;
export const MCP_TIMEOUT_MS = 90_000;

export function readsDestinations(ctx: AgentCtx): string[] {
  return [hostOf(ctx.chains.bsc.rpc), hostOf(ctx.chains.opbnb.rpc), hostOf(ctx.chains.greenfield.tendermint)];
}

interface Planned {
  name: string;
  tool: string;
  chain: number | string;
  args: Record<string, unknown>;
  /** Checks the answer; a string is why it is wrong. */
  check?: (r: unknown) => string | null;
}

export function plannedCalls(ctx: AgentCtx): Planned[] {
  const c = ctx.chains;
  const who = ctx.signer?.address ?? IDENTITY_REGISTRY_97;
  const chainIs = (want: number) => (r: unknown) => {
    const id = /"?chainId"?\s*[:=]\s*"?(\d+)/.exec(typeof r === 'string' ? r : JSON.stringify(r))?.[1];
    return Number(id) === want ? null : `the server reported chain id ${id ?? 'none'}, expected ${want}`;
  };
  return [
    { name: 'get_chain_info', tool: 'get_chain_info', chain: c.bsc.id, args: { network: c.bsc.mcpNetwork }, check: chainIs(c.bsc.id) },
    { name: 'get_chain_info', tool: 'get_chain_info', chain: c.opbnb.id, args: { network: c.opbnb.mcpNetwork }, check: chainIs(c.opbnb.id) },
    { name: 'get_latest_block', tool: 'get_latest_block', chain: c.bsc.id, args: { network: c.bsc.mcpNetwork, includeTransactionHashes: false } },
    { name: 'get_latest_block', tool: 'get_latest_block', chain: c.opbnb.id, args: { network: c.opbnb.mcpNetwork, includeTransactionHashes: false } },
    { name: 'get_native_balance', tool: 'get_native_balance', chain: c.bsc.id, args: { network: c.bsc.mcpNetwork, address: who, privateKey: '' } },
    { name: 'get_native_balance', tool: 'get_native_balance', chain: c.opbnb.id, args: { network: c.opbnb.mcpNetwork, address: who, privateKey: '' } },
    {
      name: 'read_contract ERC-8004 registry name()',
      tool: 'read_contract',
      chain: c.bsc.id,
      args: { network: c.bsc.mcpNetwork, contractAddress: IDENTITY_REGISTRY_97, abi: ERC721_NAME, functionName: 'name', args: [] },
    },
    {
      name: 'read_contract WBNB symbol()',
      tool: 'read_contract',
      chain: c.opbnb.id,
      args: { network: c.opbnb.mcpNetwork, contractAddress: WBNB_5611, abi: ERC20_SYMBOL, functionName: 'symbol', args: [] },
    },
    { name: 'get_erc8004_agent 1', tool: 'get_erc8004_agent', chain: c.bsc.id, args: { network: c.bsc.mcpNetwork, agentId: '1' } },
    { name: 'gnfd_get_all_sps', tool: 'gnfd_get_all_sps', chain: c.greenfield.id, args: { network: c.greenfield.mcpNetwork } },
  ];
}

/** A short, key-free summary of a tool's answer. */
export function summarise(text: string): unknown {
  try {
    const v = JSON.parse(text) as unknown;
    const s = JSON.stringify(v);
    if (s.length <= 400) return v;
    if (Array.isArray(v)) return { items: v.length, first: JSON.stringify(v[0]).slice(0, 300) };
    if (v && typeof v === 'object') {
      const o: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v)) {
        if (Array.isArray(x)) o[k] = `[${x.length} items]`;
        else if (x && typeof x === 'object') o[k] = JSON.stringify(x).slice(0, 120);
        else o[k] = x;
      }
      return o;
    }
    return s.slice(0, 400);
  } catch {
    return text.slice(0, 400);
  }
}

/** One MCP tool call, tried up to `max` times (within the step's deadline); an error answer counts as a failed try. */
export async function mcpCall(ctx: AgentCtx, mcp: McpClient, p: Planned, max = MCP_ATTEMPTS): Promise<Call> {
  const redact = ctx.signer?.redact ?? ((s: string) => s);
  const r: Attempted<ToolResult> = await tryAttempts(
    async (signal) => {
      const res = await mcp.callTool(p.tool, p.args, signal);
      if (res.isError) throw new Error(res.text.split('\n').slice(0, 3).join(' ').slice(0, 300));
      const bad = p.check?.(res.text) ?? null;
      if (bad) throw new Error(bad);
      return res;
    },
    {
      max,
      timeoutMs: MCP_TIMEOUT_MS,
      pauseMs: READ_PAUSES_MS,
      clock: ctx.clock,
      redact,
      timeoutText: /took too long to respond|timed out|timeout/i,
      ...(ctx.deadline !== undefined ? { deadline: ctx.deadline } : {}),
    },
  );
  return { name: p.name, chain: p.chain, ok: r.ok, attempts: r.attempts, ...(r.ok ? { result: summarise(redact(r.value.text)) } : stoppedNote(r, max)) };
}

export async function mcpReads(ctx: AgentCtx): Promise<StepOutcome> {
  const mcp = new McpClient(ctx.mcp ?? MCP_DEFAULT, childEnv(ctx.env ?? {}));
  const calls: Call[] = [];
  let server: unknown;
  try {
    const init = await tryAttempts((signal) => mcp.initialize(signal), { max: 1, timeoutMs: 30_000, clock: ctx.clock });
    calls.push({ name: 'initialize', chain: null, ok: init.ok, attempts: init.attempts });
    if (!init.ok) return { status: 'failed', reason: `the MCP server did not start: ${mcp.stderr().slice(-300)}`, calls, detail: {} };
    server = init.value.serverInfo ?? null;
    // Side by side (the server answers requests by id): through the mixnet one answer can take tens of
    // seconds, and one after another the reads took 13 minutes in run 20261221-195149.
    const done = await Promise.all(
      plannedCalls(ctx).map(async (p) => {
        ctx.say(`agent: mcp-reads: ${p.name} (chain ${p.chain})`);
        return mcpCall(ctx, mcp, p);
      }),
    );
    calls.push(...done);
  } finally {
    mcp.close();
  }
  const failed = calls.filter((c) => !c.ok);
  return {
    status: failed.length === 0 ? 'ok' : 'failed',
    reason:
      failed.length === 0
        ? null
        : `${failed.length} of ${calls.length} calls failed after their attempts: ${failed.map((c) => `${c.name} (${c.chain})`).join(', ')}`,
    calls,
    detail: {
      server,
      package: `${MCP_PACKAGE.name} ${MCP_PACKAGE.version}`,
      key_given_to_server: false,
      balance_of: ctx.signer ? 'the agent address' : `the ERC-8004 registry ${IDENTITY_REGISTRY_97} (no key, so no agent address)`,
    },
  };
}
