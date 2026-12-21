// The new-heads subscription, against a stand-in WebSocket.

import { describe, expect, it } from 'vitest';

import { holdSocket } from '../box/subscribe.ts';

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
