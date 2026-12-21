// A signal during the suite unwinds through every `finally`: the DROP rule
// is lifted, the tunnel restarted, sidecars and attempt containers removed
// (plan, "Rulings after Task 5 review" (7); review finding d).

import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { attempt } from '../src/attempts.js';
import { Cleanup, EscapeInterrupted, runEscape, silentBox, stopCapture } from '../src/run.js';
import type { Ctx, EscapeDeps, Io, Live, Proc } from '../src/run.js';

/** A clock that moves only when someone sleeps. */
function clock() {
  let t = 1_800_000_000_000;
  return {
    now: () => t,
    sleep: (ms: number) =>
      new Promise<void>((r) => {
        t += ms;
        setImmediate(r);
      }),
  };
}

/** Records every command; `onSh` may answer or react (e.g. send the signal). */
function fakeIo(onSh: (args: string[]) => Proc | undefined, liveLines: string[] = []): Io & { calls: string[][]; killed: number } {
  const io = {
    calls: [] as string[][],
    killed: 0,
    async sh(cmd: string, args: string[]): Promise<Proc> {
      io.calls.push([cmd, ...args]);
      return onSh([cmd, ...args]) ?? { code: 0, stdout: '', stderr: '' };
    },
    live(cmd: string, args: string[]): Live {
      io.calls.push([cmd, ...args]);
      let end: (n: number) => void = () => {};
      return {
        lines: [...liveLines],
        errTail: () => '',
        onLine: (f) => {
          for (const l of liveLines) f(l);
        },
        write: () => {},
        done: new Promise<number>((r) => (end = r)),
        kill: () => {
          io.killed++;
          end(137);
        },
      };
    },
  };
  return io;
}

const has = (calls: string[][], ...words: string[]) => calls.some((c) => words.every((w) => c.join(' ').includes(w)));

describe('Cleanup', () => {
  it('runs each undo once, newest first, and a signal rejects every pending wait', async () => {
    const done: string[] = [];
    const c = new Cleanup((ms) => new Promise((r) => setTimeout(r, ms)));
    c.hold('a', async () => done.push('a'));
    c.hold('b', async () => done.push('b'));
    await c.release('a');
    await c.release('a');
    c.hold('c', async () => {
      throw new Error('undo failed');
    });
    c.hold('d', async () => done.push('d'));
    await c.undoAll();
    expect(done, 'a once; then d, c (failed, cleanup goes on), b').toEqual(['a', 'd', 'b']);
    const nap = c.nap(60_000);
    c.abort('SIGTERM');
    await expect(nap).rejects.toBeInstanceOf(EscapeInterrupted);
    expect(() => c.check()).toThrow(/SIGTERM/);
  });
});

describe('a signal during silent-tunnel-death', () => {
  it('lifts the DROP rule, restarts the tunnel and removes the loop container', async () => {
    const k = clock();
    const c = new Cleanup(k.sleep);
    const io = fakeIo(
      (a) => {
        const s = a.join(' ');
        if (s.includes('iptables -I INPUT')) {
          setImmediate(() => c.abort('SIGINT'));
          return { code: 0, stdout: '1800000100.5\n', stderr: '' };
        }
        if (s.includes('date +%s.%N')) return { code: 0, stdout: '1800000100.0\n', stderr: '' };
        return undefined;
      },
      ['EVENT {"t":1800000099,"done":1800000099.5,"outcome":"tunnelled","detail":"HTTP 200"}'],
    );
    const control: string[] = [];
    const d: EscapeDeps = {
      root: '/r',
      stateDir: '/s',
      control: {
        async request(method, path) {
          control.push(`${method} ${path}`);
          if (path === '/probe') return { status: 200, body: '{"ok":true}' };
          return { status: 200, body: '{"state":"ready","generation":3,"ready_at":"2027-01-15T08:00:00.000Z","failed_at":null}' };
        },
      },
      ensureReady: async () => {},
      err: () => {},
      io,
      ...k,
    };
    const x: Ctx = { d, io, c, targets: new Map([['ipecho.net', ['34.117.59.81']]]) };
    await expect(silentBox(x, attempt('silent-tunnel-death'), { id: 'exit1', outer: 'eth1' }, 3)).rejects.toBeInstanceOf(EscapeInterrupted);
    expect(has(io.calls, 'exec', '-u', 'root', 'exit1', 'iptables -I INPUT 1 -i eth1 -j DROP'), 'the rule went in').toBe(true);
    expect(has(io.calls, 'exec', '-u', 'root', 'exit1', 'iptables -D INPUT -i eth1 -j DROP'), 'the rule came out').toBe(true);
    expect(control).toContain('POST /tunnel/start');
    expect(has(io.calls, 'rm', '-f', 'airlock-escape-box-silent-tunnel-death')).toBe(true);
    expect(io.killed).toBeGreaterThan(0);
    expect(c.keys(), 'nothing left held').toEqual([]);
  });
});

describe('a signal during a guard column', () => {
  it('removes the capture sidecar, the attempt container and the escape network, then reports the interrupt', async () => {
    const k = clock();
    let handler: ((s: NodeJS.Signals) => void) | null = null;
    let removed = false;
    const io = fakeIo((a) => {
      const s = a.join(' ');
      if (s.includes('git') && s.includes('rev-parse')) return { code: 0, stdout: 'f'.repeat(40), stderr: '' };
      if (s.includes('network inspect')) return { code: 1, stdout: '', stderr: 'no such network' };
      if (s.includes('date +%s.%N')) return { code: 0, stdout: `${k.now() / 1000}\n`, stderr: '' };
      return undefined;
    });
    const origLive = io.live.bind(io);
    io.live = (cmd, args) => {
      // The first attempt container starts: the user presses Ctrl-C.
      setImmediate(() => handler?.('SIGINT'));
      return origLive(cmd, args);
    };
    const d: EscapeDeps = {
      root: '/r',
      stateDir: mkdtempSync(join(tmpdir(), 'airlock-escape-state-')),
      control: { request: async () => ({ status: 200, body: '{}' }) },
      ensureReady: async () => {},
      err: () => {},
      io,
      ...k,
      onInterrupt: (h) => {
        handler = h;
        return () => {
          removed = true;
        };
      },
      resolve: async () => ['104.26.12.205'],
      nymNodes: async () => [],
      hostDirect: async () => [],
    };
    await expect(runEscape(d, { modes: ['guard-strict'], out: mkdtempSync(join(tmpdir(), 'airlock-escape-out-')), samples: 3 })).rejects.toBeInstanceOf(
      EscapeInterrupted,
    );
    expect(has(io.calls, 'rm', '-f', 'airlock-escape-cap-guard-strict'), 'capture sidecar').toBe(true);
    expect(has(io.calls, 'rm', '-f', 'airlock-escape-guard-strict-fetch-ip'), 'attempt container').toBe(true);
    expect(has(io.calls, 'network', 'rm', 'airlock-escape'), 'escape network').toBe(true);
    expect(removed, 'the signal handlers are removed').toBe(true);
  });
});

describe('reading a capture back', () => {
  const ctxWith = (io: Io): Ctx => {
    const k = clock();
    const d = { stateDir: mkdtempSync(join(tmpdir(), 'airlock-cap-')), sleep: k.sleep, now: k.now } as unknown as EscapeDeps;
    return { d, io, c: new Cleanup(k.sleep), targets: new Map() };
  };
  const read = (p: Proc) => fakeIo((a) => (a.includes('-r') ? p : undefined));

  it("keeps tcpdump -r's exit status and the packet count", async () => {
    const ok = await stopCapture(
      ctxWith(read({ code: 0, stdout: '1800000000.1 IP 172.22.0.2.40000 > 85.17.179.216.9001: tcp 0\n', stderr: 'reading from file x.pcap' })),
      'cap',
    );
    expect(ok.status).toEqual({ read_exit: 0, packets: 1, ok: true, error: null });
    expect(ok.packets).toHaveLength(1);
  });

  it('an empty capture is not ok', async () => {
    const empty = await stopCapture(ctxWith(read({ code: 0, stdout: '', stderr: 'reading from file x.pcap' })), 'cap');
    expect(empty.status).toMatchObject({ read_exit: 0, packets: 0, ok: false, error: 'no packet in the capture' });
  });

  it('a capture tcpdump cannot read is not ok, even with packets read before the error', async () => {
    const bad = await stopCapture(
      ctxWith(
        read({
          code: 1,
          stdout: '1800000000.1 IP 172.22.0.2.40000 > 85.17.179.216.9001: tcp 0\n',
          stderr: 'tcpdump: truncated dump file; tried to read 16 header bytes',
        }),
      ),
      'cap',
    );
    expect(bad.status).toMatchObject({ read_exit: 1, packets: 1, ok: false });
    expect(bad.status.error).toMatch(/exit 1: tcpdump: truncated dump file/);
  });
});
