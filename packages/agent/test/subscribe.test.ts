// The new-heads subscription, against a stand-in WebSocket.

import { describe, expect, it } from 'vitest';

import { CHAINS } from '../box/chains.ts';
import type { AgentCtx } from '../box/steps.ts';
import { holdSocket, subscribe, SUBSCRIBE_TRIES } from '../box/subscribe.ts';

function fakeWs(chainId: string, blocks: number, closeAfter: number | null = null): typeof WebSocket {
  return class extends EventTarget {
    constructor(_url: string) {
      super();
      setTimeout(() => this.dispatchEvent(new Event('open')), 5);
    }
    send(s: string) {
      const m = JSON.parse(s) as { id: number; method: string };
      const reply = (o: unknown) => setTimeout(() => this.dispatchEvent(Object.assign(new Event('message'), { data: JSON.stringify(o) })), 1);
      if (m.method === 'eth_chainId') reply({ jsonrpc: '2.0', id: m.id, result: chainId });
      if (m.method === 'eth_subscribe') {
        reply({ jsonrpc: '2.0', id: m.id, result: '0xsub' });
        for (let i = 0; i < blocks; i++)
          setTimeout(
            () =>
              this.dispatchEvent(
                Object.assign(new Event('message'), {
                  data: JSON.stringify({
                    jsonrpc: '2.0',
                    method: 'eth_subscription',
                    params: { subscription: '0xsub', result: { number: `0x${(100 + i).toString(16)}` } },
                  }),
                }),
              ),
            10 + i * 5,
          );
        if (closeAfter !== null) setTimeout(() => this.dispatchEvent(Object.assign(new Event('close'), { code: 1006 })), closeAfter);
      }
    }
    close() {}
  } as unknown as typeof WebSocket;
}

describe('subscribe', () => {
  it('counts new heads until the window ends', async () => {
    const r = await holdSocket('wss://x', 5611, Date.now() + 200, Date.now, fakeWs('0x15eb', 5));
    expect(r).toMatchObject({ endedByWindow: true, error: null, chainId: 5611 });
    expect(r.blocks).toEqual([100, 101, 102, 103, 104]);
  });
  it('a socket that reports another chain is refused before subscribing', async () => {
    const r = await holdSocket('wss://x', 5611, Date.now() + 200, Date.now, fakeWs('0x38', 5));
    expect(r.endedByWindow).toBe(false);
    expect(r.error).toMatch(/chain id 56, expected 5611/);
    expect(r.blocks).toEqual([]);
  });
  it('a socket that closes early is a failed try, with the blocks it got', async () => {
    const r = await holdSocket('wss://x', 5611, Date.now() + 500, Date.now, fakeWs('0x15eb', 3, 40));
    expect(r.endedByWindow).toBe(false);
    expect(r.error).toMatch(/closed \(1006\)/);
    expect(r.blocks.length).toBe(3);
  });
});

/** Sockets that fail with an error for the first `failing` opens, then behave like fakeWs. */
function flaky(failing: number, blocks: number): { Ws: typeof WebSocket; opened: () => number } {
  let n = 0;
  const Good = fakeWs('0x15eb', blocks);
  const Ws = class extends EventTarget {
    constructor(url: string) {
      super();
      n++;
      if (n <= failing) {
        setTimeout(() => this.dispatchEvent(new Event('error')), 2);
        return;
      }
      return new Good(url) as unknown as this;
    }
    send() {}
    close() {}
  } as unknown as typeof WebSocket;
  return { Ws, opened: () => n };
}

const sctx = (): AgentCtx => ({
  chains: CHAINS,
  signer: null,
  clock: { now: Date.now, sleep: async () => {} },
  reportPath: null,
  artifacts: { anchor: { abi: [], bytecode: '0x', deployed: {} }, token: { abi: [], bytecode: '0x', deployed: {} } },
  say: () => {},
});

describe('subscribe, through a lossy path', () => {
  it('sockets that fail while opening are reopened (each a recorded try); the window starts at the first block and must be held to its end', async () => {
    const f = flaky(2, 40);
    const o = await subscribe(sctx(), f.Ws, { windowS: 0.15, openS: 5 });
    expect(o.status).toBe('ok');
    const a = o.calls[0]!.attempts;
    expect(a.map((x) => x.ok)).toEqual([false, false, true]);
    expect(f.opened()).toBe(3);
    expect(o.detail['blocks']).toBeGreaterThan(0);
  });

  it('gives up when no socket has delivered a block by the end of the opening phase, at most SUBSCRIBE_TRIES sockets', async () => {
    const f = flaky(1000, 0);
    const o = await subscribe(sctx(), f.Ws, { windowS: 0.1, openS: 0.3 });
    expect(o.status).toBe('failed');
    expect(f.opened()).toBeLessThanOrEqual(SUBSCRIBE_TRIES);
    expect(SUBSCRIBE_TRIES).toBeGreaterThanOrEqual(5);
    expect(o.reason).toMatch(/no socket delivered a block|not held/);
  });
});
