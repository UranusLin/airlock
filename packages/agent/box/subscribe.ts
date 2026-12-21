// subscribe: a WebSocket new-heads subscription on opBNB testnet held for
// 60 s (Node's built-in WebSocket, eth_subscribe "newHeads"). The chain id is
// asked on the same socket first and must be 5611. The 60 s window starts at
// the first block; until then sockets may be opened for up to 60 s (the
// opening phase). A socket that fails is recorded as a failed try and a new
// one is opened (at most SUBSCRIBE_TRIES in all, with the growing pauses of
// every read); blocks are counted across tries. The step is ok when a socket
// is still receiving when the window ends.

import { READ_PAUSES_MS } from './attempts.ts';
import type { Attempt } from './attempts.ts';
import { hostOf } from './steps.ts';
import type { AgentCtx, StepOutcome } from './steps.ts';

export const SUBSCRIBE_S = 60;
/** How long sockets may be opened before a first block arrives (in run 20261221-195149 two sockets failed within 21 s, the third gave no block in 30 s). */
export const SUBSCRIBE_OPEN_S = 60;
export const SUBSCRIBE_TRIES = 5;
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
  /** When the window ends (ms): `until` if given, else set by this socket's first block. */
  windowEnd: number | null;
}

/**
 * One socket until `until` (ms) or until it fails. With `until` null, the
 * window is `windowMs` from this socket's first block.
 */
export function holdSocket(
  url: string,
  wantChain: number,
  until: number | null,
  now: () => number,
  Ws: typeof WebSocket = WebSocket,
  windowMs = SUBSCRIBE_S * 1000,
): Promise<TryResult> {
  return new Promise((resolve) => {
    const blocks: number[] = [];
    let chainId: number | null = null;
    let done = false;
    let opened = false;
    let windowEnd = until;
    let windowTimer: ReturnType<typeof setTimeout> | undefined;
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
      resolve({ blocks, error, timeout, chainId, endedByWindow, windowEnd });
    };
    const openTimer = setTimeout(() => {
      if (!opened || blocks.length === 0) finish(`no block within ${OPEN_TIMEOUT_MS} ms of opening`, false, true);
    }, OPEN_TIMEOUT_MS);
    const arm = (end: number) => {
      windowTimer = setTimeout(() => finish(null, true), Math.max(0, end - now()));
    };
    if (windowEnd !== null) arm(windowEnd);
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
        if (windowEnd === null) {
          windowEnd = now() + windowMs;
          arm(windowEnd);
        }
      }
    });
    ws.addEventListener('error', () => finish('socket error', false));
    ws.addEventListener('close', (ev: CloseEvent) => finish(`socket closed (${ev.code})`, false));
  });
}

export async function subscribe(ctx: AgentCtx, Ws: typeof WebSocket = WebSocket, o: { windowS?: number; openS?: number } = {}): Promise<StepOutcome> {
  const url = ctx.chains.opbnb.ws;
  const windowS = o.windowS ?? SUBSCRIBE_S;
  const openBy = ctx.clock.now() + (o.openS ?? SUBSCRIBE_OPEN_S) * 1000;
  let windowEnd: number | null = null;
  const attempts: Attempt[] = [];
  const blocks: number[] = [];
  let held = false;
  for (let n = 1; n <= SUBSCRIBE_TRIES; n++) {
    if (windowEnd === null ? ctx.clock.now() >= openBy : ctx.clock.now() >= windowEnd) break;
    const t = ctx.clock.now() / 1000;
    const r = await holdSocket(url, ctx.chains.opbnb.id, windowEnd, ctx.clock.now, Ws, windowS * 1000);
    windowEnd ??= r.windowEnd;
    blocks.push(...r.blocks);
    const ok = r.endedByWindow && r.blocks.length > 0;
    attempts.push({ n, t, done: ctx.clock.now() / 1000, ok, timeout: r.timeout, error: ok ? null : (r.error ?? 'no block received') });
    ctx.say(`agent: subscribe: try ${n}: ${r.blocks.length} blocks${r.error ? `, ${r.error}` : ''}`);
    if (r.endedByWindow) {
      held = r.blocks.length > 0;
      break;
    }
    if (n < SUBSCRIBE_TRIES) await ctx.clock.sleep(READ_PAUSES_MS[Math.min(n - 1, READ_PAUSES_MS.length - 1)] ?? 2000);
  }
  const uniq = [...new Set(blocks)].sort((a, b) => a - b);
  const reason = held
    ? null
    : windowEnd === null
      ? `no socket delivered a block within the ${o.openS ?? SUBSCRIBE_OPEN_S} s opening phase (${attempts.length} of ${SUBSCRIBE_TRIES} tries)`
      : `the subscription was not held to the end of the ${windowS} s window (${attempts.length} of ${SUBSCRIBE_TRIES} tries)`;
  return {
    status: held ? 'ok' : 'failed',
    reason,
    chain: ctx.chains.opbnb.id,
    calls: [{ name: 'eth_subscribe newHeads', chain: ctx.chains.opbnb.id, ok: held, attempts, result: { blocks: uniq.length } }],
    detail: {
      url,
      window_s: windowS,
      open_s: o.openS ?? SUBSCRIBE_OPEN_S,
      blocks: uniq.length,
      first_block: uniq[0] ?? null,
      last_block: uniq[uniq.length - 1] ?? null,
      provider: 'PublicNode (the BNB Chain opBNB testnet endpoint has no WebSocket)',
    },
  };
}
