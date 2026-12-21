// The agent's rules that need no chain: testnets only, every attempt
// recorded, the key never in any output, steps in order, the no-key path.

import { describe, expect, it } from 'vitest';

import { tally, tryAttempts } from '../box/attempts.ts';
import type { Clock } from '../box/attempts.ts';
import { assertTestnets, CHAINS, MainnetRefused } from '../box/chains.ts';
import { childEnv, loadKey, redactor } from '../box/key.ts';
import { gasPaidBy } from '../box/identity.ts';
import { ORDER, runSteps, STEP_BUDGET_MS } from '../box/run.ts';
import type { AgentCtx } from '../box/steps.ts';

// A well-known test key (anvil's account 0); never a real one.
const DUMMY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';

function fakeClock(): Clock & { t: number } {
  const c = {
    t: 1_800_000_000_000,
    now: () => c.t,
    sleep: async (ms: number) => {
      c.t += ms;
    },
  };
  return c;
}

describe('testnets only', () => {
  it('accepts the three configured testnets', () => {
    expect(() => assertTestnets([CHAINS.bsc.id, CHAINS.opbnb.id, CHAINS.greenfield.id])).not.toThrow();
  });
  it('refuses a mainnet id, naming it', () => {
    expect(() => assertTestnets([97, 56])).toThrow(MainnetRefused);
    expect(() => assertTestnets([204])).toThrow(/204/);
    expect(() => assertTestnets(['greenfield_1017-1'])).toThrow(/greenfield_1017-1/);
  });
  it('refuses any id that is not one of the three testnets (allow list, not a deny list)', () => {
    expect(() => assertTestnets([11155111])).toThrow(MainnetRefused);
  });
  it('the configured chains are exactly 97, 5611 and greenfield_5600-1', () => {
    expect([CHAINS.bsc.id, CHAINS.opbnb.id, CHAINS.greenfield.id]).toEqual([97, 5611, 'greenfield_5600-1']);
  });
});

describe('attempts', () => {
  it('records every attempt, its failure and its timeout; never retries silently', async () => {
    const clock = fakeClock();
    let n = 0;
    const r = await tryAttempts(
      async (signal) => {
        n++;
        if (n === 1) throw new Error('connect ECONNRESET');
        if (n === 2) {
          await new Promise((_, rej) => signal.addEventListener('abort', () => rej(signal.reason)));
        }
        return 'answer';
      },
      { max: 3, timeoutMs: 1000, pauseMs: 0, clock: { now: clock.now, sleep: async () => {} } },
    );
    expect(r.ok).toBe(true);
    expect(r.attempts.map((a) => [a.n, a.ok, a.timeout])).toEqual([
      [1, false, false],
      [2, false, true],
      [3, true, false],
    ]);
    expect(r.attempts[0]?.error).toMatch(/ECONNRESET/);
    expect(tally(r.attempts)).toEqual({ attempts: 3, failures: 2, timeouts: 1 });
  });

  it('stops at the cap and says so', async () => {
    const r = await tryAttempts(async () => Promise.reject(new Error('nope')), { max: 2, timeoutMs: 1000, pauseMs: 0, clock: fakeClock() });
    expect(r.ok).toBe(false);
    expect(tally(r.attempts)).toEqual({ attempts: 2, failures: 2, timeouts: 0 });
  });

  it('a non-retryable call is tried once', async () => {
    let n = 0;
    const r = await tryAttempts(
      async () => {
        n++;
        throw new Error('broadcast failed');
      },
      { max: 1, timeoutMs: 1000, clock: fakeClock() },
    );
    expect(n).toBe(1);
    expect(r.attempts).toHaveLength(1);
  });

  it('waits longer before each later try (the pauses grow), and records every try', async () => {
    const clock = fakeClock();
    const t0 = clock.t / 1000;
    const r = await tryAttempts(async () => Promise.reject(new Error('fetch failed')), {
      max: 5,
      timeoutMs: 1000,
      pauseMs: [2000, 5000, 10000, 20000],
      clock,
    });
    expect(r.ok).toBe(false);
    expect(r.attempts.map((a) => a.t - t0)).toEqual([0, 2, 7, 17, 37]);
  });

  it('starts no new try once the deadline has passed, and says it stopped early', async () => {
    const clock = fakeClock();
    const r = await tryAttempts(async () => Promise.reject(new Error('fetch failed')), {
      max: 5,
      timeoutMs: 1000,
      pauseMs: [2000, 5000],
      deadline: clock.t + 6000,
      clock,
    });
    expect(r.ok).toBe(false);
    expect(r.attempts).toHaveLength(2);
    expect(r.ok === false && r.stopped).toBe(true);
    const all = await tryAttempts(async () => Promise.reject(new Error('x')), { max: 2, timeoutMs: 1000, pauseMs: 0, clock: fakeClock() });
    expect(all.ok === false && all.stopped).toBe(false);
  });

  it('a call that would start after the deadline makes no try at all, and says it was stopped', async () => {
    const clock = fakeClock();
    let n = 0;
    const r = await tryAttempts(
      async () => {
        n++;
        return 'x';
      },
      { max: 5, timeoutMs: 1000, deadline: clock.t, clock },
    );
    expect(n).toBe(0);
    expect(r.ok).toBe(false);
    expect(r.attempts).toEqual([]);
    expect(r.ok === false && r.stopped).toBe(true);
  });

  it('error text passes through the redactor', async () => {
    const r = await tryAttempts(async () => Promise.reject(new Error(`bad key ${DUMMY}`)), {
      max: 1,
      timeoutMs: 1000,
      clock: fakeClock(),
      redact: redactor(DUMMY),
    });
    expect(r.attempts[0]?.error).not.toContain(DUMMY.slice(2));
    expect(r.attempts[0]?.error).toContain('[redacted]');
  });
});

describe('the key', () => {
  it('is read only from AIRLOCK_AGENT_PK and removed from the environment it came from', () => {
    const env: Record<string, string | undefined> = { AIRLOCK_AGENT_PK: DUMMY, PATH: '/bin' };
    const s = loadKey(env);
    expect(s?.address).toBe('0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266');
    expect(env['AIRLOCK_AGENT_PK']).toBeUndefined();
  });
  it('absent: null; malformed: an error that does not repeat the value', () => {
    expect(loadKey({})).toBeNull();
    expect(loadKey({ AIRLOCK_AGENT_PK: '' })).toBeNull();
    const bad = 'not-a-key-1234567890';
    expect(() => loadKey({ AIRLOCK_AGENT_PK: bad })).toThrow(/AIRLOCK_AGENT_PK/);
    try {
      loadKey({ AIRLOCK_AGENT_PK: bad });
    } catch (e) {
      expect(String(e)).not.toContain(bad);
    }
  });
  it('redacts the key with and without 0x, in either case', () => {
    const r = redactor(DUMMY);
    expect(r(`a ${DUMMY} b ${DUMMY.slice(2).toUpperCase()} c`)).toBe('a [redacted] b [redacted] c');
  });
  it('child processes never inherit it (nor PRIVATE_KEY)', () => {
    const e = childEnv({ AIRLOCK_AGENT_PK: DUMMY, PRIVATE_KEY: DUMMY, HOME: '/h' });
    expect(e).toEqual({ HOME: '/h' });
  });
});

describe('who paid the gas', () => {
  it('a zero gas price is a sponsored (MegaFuel) transaction; anything else is self-paid', () => {
    expect(gasPaidBy({ gasPrice: 0n })).toBe('sponsored');
    expect(gasPaidBy({ gasPrice: 1_000_000_000n })).toBe('self-paid');
    expect(gasPaidBy({ maxFeePerGas: 0n, gasPrice: null })).toBe('sponsored');
    expect(gasPaidBy({})).toBe('unknown');
  });
});

function ctx(over: Partial<AgentCtx> = {}): AgentCtx {
  const clock = fakeClock();
  return {
    chains: CHAINS,
    signer: null,
    clock,
    reportPath: null,
    artifacts: { anchor: { abi: [], bytecode: '0x', deployed: {} }, token: { abi: [], bytecode: '0x', deployed: {} } },
    say: () => {},
    impl: {
      'mcp-reads': async () => ({ status: 'ok', reason: null, calls: [], detail: {} }),
      subscribe: async () => ({ status: 'ok', reason: null, calls: [], detail: { blocks: 3 } }),
    },
    ...over,
  };
}

describe('steps', () => {
  it('run in the plan order and every step is reported', async () => {
    const out = await runSteps(ctx(), ORDER);
    expect(out.map((s) => s.step)).toEqual(['identity', 'mcp-reads', 'subscribe', 'pay', 'evidence']);
    expect(ORDER).toEqual(['identity', 'mcp-reads', 'subscribe', 'pay', 'evidence']);
  });

  it('without a key the read steps run and the signing steps are skipped: no key (never faked)', async () => {
    const ran: string[] = [];
    const c = ctx({
      impl: {
        identity: async () => {
          ran.push('identity');
          return { status: 'ok', reason: null, calls: [], detail: {} };
        },
        'mcp-reads': async () => {
          ran.push('mcp-reads');
          return { status: 'ok', reason: null, calls: [], detail: {} };
        },
        subscribe: async () => {
          ran.push('subscribe');
          return { status: 'ok', reason: null, calls: [], detail: {} };
        },
        pay: async () => {
          ran.push('pay');
          return { status: 'ok', reason: null, calls: [], detail: {} };
        },
        evidence: async () => {
          ran.push('evidence');
          return { status: 'ok', reason: null, calls: [], detail: {} };
        },
      },
    });
    const out = await runSteps(c, ORDER);
    expect(ran).toEqual(['mcp-reads', 'subscribe']);
    for (const s of out.filter((x) => ['identity', 'pay', 'evidence'].includes(x.step))) {
      expect(s).toMatchObject({ status: 'skipped', reason: 'no key', skipped: 'no key', tx: null, attempts: 0, failures: 0, timeouts: 0 });
    }
  });

  it('with a key, evidence without a routing report is skipped with that reason', async () => {
    const signer = loadKey({ AIRLOCK_AGENT_PK: DUMMY });
    const out = await runSteps(
      ctx({
        signer,
        impl: {
          identity: async () => ({ status: 'ok', reason: null, calls: [], detail: {} }),
          pay: async () => ({ status: 'ok', reason: null, calls: [], detail: {} }),
          'mcp-reads': async () => ({ status: 'ok', reason: null, calls: [], detail: {} }),
          subscribe: async () => ({ status: 'ok', reason: null, calls: [], detail: {} }),
        },
      }),
      ['evidence'],
    );
    expect(out[0]).toMatchObject({ step: 'evidence', status: 'skipped' });
    expect(out[0]?.reason).toMatch(/routing report/);
  });

  it('a step that throws is failed, with its (redacted) error, and later steps still run', async () => {
    const signer = loadKey({ AIRLOCK_AGENT_PK: DUMMY });
    const out = await runSteps(
      ctx({
        signer,
        impl: {
          identity: async () => {
            throw new Error(`rpc said no to ${DUMMY}`);
          },
          'mcp-reads': async () => ({ status: 'ok', reason: null, calls: [], detail: {} }),
          subscribe: async () => ({ status: 'ok', reason: null, calls: [], detail: {} }),
          pay: async () => ({ status: 'ok', reason: null, calls: [], detail: {} }),
        },
      }),
      ['identity', 'mcp-reads'],
    );
    expect(out[0]?.status).toBe('failed');
    expect(out[0]?.reason).toContain('[redacted]');
    expect(JSON.stringify(out)).not.toContain(DUMMY.slice(2));
    expect(out[1]?.status).toBe('ok');
  });

  it('each step gets its own time budget: the deadline its tries may not start after', async () => {
    const clock = fakeClock();
    const seen: Record<string, number | undefined> = {};
    const record = (name: string) => async (c: AgentCtx) => {
      seen[name] = c.deadline === undefined ? undefined : c.deadline - clock.t;
      return { status: 'ok' as const, reason: null, calls: [], detail: {} };
    };
    await runSteps(
      {
        ...ctx(),
        clock,
        signer: loadKey({ AIRLOCK_AGENT_PK: DUMMY }),
        reportPath: '/x',
        impl: {
          identity: record('identity'),
          'mcp-reads': record('mcp-reads'),
          subscribe: record('subscribe'),
          pay: record('pay'),
          evidence: record('evidence'),
        },
      },
      ORDER,
    );
    expect(seen).toEqual(STEP_BUDGET_MS);
    const agentStage = STEP_BUDGET_MS.identity + STEP_BUDGET_MS['mcp-reads'] + STEP_BUDGET_MS.subscribe + STEP_BUDGET_MS.pay;
    expect(agentStage).toBeLessThanOrEqual(9 * 60_000);
  });

  it('totals the attempts of every call in a step', async () => {
    const a = (ok: boolean, timeout = false) => ({ n: 1, t: 0, done: 1, ok, timeout, error: ok ? null : 'x' });
    const out = await runSteps(
      ctx({
        impl: {
          'mcp-reads': async () => ({
            status: 'failed',
            reason: '1 of 2 calls failed',
            calls: [
              { name: 'a', chain: 97, ok: true, attempts: [a(false, true), a(true)] },
              { name: 'b', chain: 5611, ok: false, attempts: [a(false), a(false), a(false)] },
            ],
            detail: {},
          }),
        },
      }),
      ['mcp-reads'],
    );
    expect(out[0]).toMatchObject({ attempts: 5, failures: 4, timeouts: 1, status: 'failed' });
  });
});
