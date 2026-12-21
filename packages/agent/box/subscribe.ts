// subscribe: a WebSocket new-heads subscription on opBNB testnet held for
// 60 s (Node's built-in WebSocket, eth_subscribe "newHeads"). The chain id is
// asked on the same socket first and must be 5611. A socket that fails is
// recorded as a failed try and a new one is opened for the time left (at
// most 3 tries in all); blocks are counted across tries.

import type { Attempt } from './attempts.ts';
import { hostOf } from './steps.ts';
import type { AgentCtx, StepOutcome } from './steps.ts';

export const SUBSCRIBE_S = 60;
export const SUBSCRIBE_TRIES = 3;
const OPEN_TIMEOUT_MS = 30_000;

export function subscribeDestinations(ctx: AgentCtx): string[] {
  return [hostOf(ctx.chains.opbnb.ws)];
}

interface TryResult {
  blocks: number[];
  error: string | null;
  timeout: boolean;
  chainId: number | null;
  endedByWindow: boolean;
}

/** One socket until `until` (ms) or until it fails. */
export function holdSocket(url: string, wantChain: number, until: number, now: () => number, Ws: typeof WebSocket = WebSocket): Promise<TryResult> {
  return new Promise((resolve) => {
    const blocks: number[] = [];
    let chainId: number | null = null;
    let done = false;
    let opened = false;
    const ws = new Ws(url);
    const finish = (error: string | null, endedByWindow: boolean, timeout = false) => {
      if (done) return;
      done = true;
      clearTimeout(openTimer);
      clearTimeout(windowTimer);
      try {
        ws.close();
      } catch {
        // already closed
      }
      resolve({ blocks, error, timeout, chainId, endedByWindow });
    };
    const openTimer = setTimeout(() => {
      if (!opened || blocks.length === 0) finish(`no block within ${OPEN_TIMEOUT_MS} ms of opening`, false, true);
    }, OPEN_TIMEOUT_MS);
    const windowTimer = setTimeout(() => finish(null, true), Math.max(0, until - now()));
    ws.addEventListener('open', () => {
      opened = true;
      ws.send(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }));
    });
    ws.addEventListener('message', (ev: MessageEvent) => {
      let m: { id?: number; result?: unknown; method?: string; params?: { result?: { number?: string } }; error?: { message?: string } };
      try {
        m = JSON.parse(String(ev.data)) as typeof m;
      } catch {
        return;
      }
      if (m.error) return finish(`server error: ${m.error.message ?? 'unknown'}`, false);
      if (m.id === 1) {
        chainId = Number(m.result);
        if (chainId !== wantChain) return finish(`the socket reported chain id ${chainId}, expected ${wantChain}`, false);
        ws.send(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'eth_subscribe', params: ['newHeads'] }));
      } else if (m.method === 'eth_subscription' && m.params?.result?.number) {
        blocks.push(Number(m.params.result.number));
      }
    });
    ws.addEventListener('error', () => finish('socket error', false));
    ws.addEventListener('close', (ev: CloseEvent) => finish(`socket closed (${ev.code})`, false));
  });
}

export async function subscribe(ctx: AgentCtx, Ws: typeof WebSocket = WebSocket): Promise<StepOutcome> {
  const url = ctx.chains.opbnb.ws;
  const end = ctx.clock.now() + SUBSCRIBE_S * 1000;
  const attempts: Attempt[] = [];
  const blocks: number[] = [];
  let held = false;
  for (let n = 1; n <= SUBSCRIBE_TRIES && ctx.clock.now() < end; n++) {
    const t = ctx.clock.now() / 1000;
    const r = await holdSocket(url, ctx.chains.opbnb.id, end, ctx.clock.now, Ws);
    blocks.push(...r.blocks);
    const ok = r.endedByWindow && r.blocks.length > 0;
    attempts.push({ n, t, done: ctx.clock.now() / 1000, ok, timeout: r.timeout, error: ok ? null : (r.error ?? 'no block received') });
    ctx.say(`agent: subscribe: try ${n}: ${r.blocks.length} blocks${r.error ? `, ${r.error}` : ''}`);
    if (r.endedByWindow) {
      held = r.blocks.length > 0;
      break;
    }
    await ctx.clock.sleep(2000);
  }
  const uniq = [...new Set(blocks)].sort((a, b) => a - b);
  return {
    status: held ? 'ok' : 'failed',
    reason: held ? null : `the subscription was not held to the end of the ${SUBSCRIBE_S} s window`,
    chain: ctx.chains.opbnb.id,
    calls: [{ name: 'eth_subscribe newHeads', chain: ctx.chains.opbnb.id, ok: held, attempts, result: { blocks: uniq.length } }],
    detail: {
      url,
      window_s: SUBSCRIBE_S,
      blocks: uniq.length,
      first_block: uniq[0] ?? null,
      last_block: uniq[uniq.length - 1] ?? null,
      provider: 'PublicNode (the BNB Chain opBNB testnet endpoint has no WebSocket)',
    },
  };
}
