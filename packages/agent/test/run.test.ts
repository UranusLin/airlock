// runAgent end to end with Docker faked: the key goes to the box by name
// only, and neither agent.json nor anything else written contains it, even
// if a program in the box printed it; this machine's address is not written.

import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import type { Io, Live } from '@airlock/escape';

import { runAgent } from '../src/agent.js';

const KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const DIRECT = '81.2.69.160';
const T = Date.now() / 1000;

function fakeIo(calls: string[][], boxLines: string[]): Io {
  return {
    sh: async (cmd, args) => {
      calls.push([cmd, ...args]);
      const a = args.join(' ');
      let stdout = '';
      if (cmd === 'git' && a.includes('rev-parse')) stdout = 'abc123\n';
      else if (a.includes(' ps -q exit')) stdout = 'exitid\n';
      else if (a.includes('ip -o -4 addr show')) stdout = '2: eth0    inet 10.77.0.2/24 brd x\n3: eth1    inet 172.18.0.2/16 brd y\n';
      else if (a.startsWith('inspect -f')) stdout = 'sha256:exit\n';
      else if (a.startsWith('image inspect')) stdout = 'sha256:box\n';
      else if (a.includes('-r /capture/')) stdout = `${T + 1} IP 172.18.0.2.40000 > 85.17.179.216.9001: tcp 100\n`;
      return { code: 0, stdout, stderr: '' };
    },
    live: (cmd, args): Live => {
      calls.push([cmd, ...args]);
      const hooks: Array<(l: string) => void> = [];
      setTimeout(() => boxLines.forEach((l) => hooks.forEach((h) => h(l))), 5);
      return {
        lines: boxLines,
        errTail: () => `oops ${KEY}`,
        onLine: (f) => hooks.push(f),
        write: () => {},
        done: new Promise((r) => setTimeout(() => r(0), 20)),
        kill: () => {},
      };
    },
  };
}

function deps(out: string, calls: string[][], lines: string[], errs: string[], flow: object) {
  const clock = { t: Date.now() };
  return {
    root: '/repo',
    stateDir: join(out, '.state'),
    control: {
      request: async (_m: string, path: string) => ({
        status: 200,
        body: path.includes('since=0')
          ? '{"seq":1,"id":1,"t":"x","proto":"dns","via":"dns","host":null,"ip":null,"port":53,"verdict":"tunnelled","reason":null}\n'
          : `${JSON.stringify(flow)}\n`,
      }),
    },
    ensureReady: async () => {},
    err: (l: string) => errs.push(l),
    now: () => clock.t,
    sleep: async (ms: number) => {
      clock.t += ms;
    },
    io: fakeIo(calls, lines),
    nymNodes: async () => ['85.17.179.216'],
    resolve: async () => [],
    hostDirect: async () => [DIRECT],
  };
}

describe('runAgent', () => {
  it("passes the key by name, and writes it nowhere (nor this machine's address)", async () => {
    const out = mkdtempSync(join(tmpdir(), 'airlock-agent-'));
    const calls: string[][] = [];
    const step = {
      step: 'mcp-reads',
      status: 'failed',
      reason: `server said ${KEY} from ${DIRECT}`,
      tx: null,
      chain: 97,
      ms: 1000,
      t: T,
      done: T + 5,
      attempts: 1,
      failures: 1,
      timeouts: 0,
      destinations: ['data-seed-prebsc-1-s1.binance.org:8545'],
      calls: [],
      detail: { k: KEY.slice(2).toUpperCase() },
    };
    const lines = [`STEP ${JSON.stringify(step)}`, 'AGENT {"node":"v24.22.1","chains":[97,5611,"greenfield_5600-1"]}'];
    const flow = {
      t: new Date((T + 1) * 1000).toISOString(),
      id: 7,
      seq: 2,
      proto: 'tcp',
      via: 'transparent',
      host: 'data-seed-prebsc-1-s1.binance.org',
      ip: '15.197.198.189',
      port: 8545,
      verdict: 'tunnelled',
      reason: null,
    };
    const errs: string[] = [];
    const r = await runAgent(deps(out, calls, lines, errs, flow), { out, id: 'r1', steps: ['mcp-reads'], env: { AIRLOCK_AGENT_PK: KEY } });
    const box = calls.find((c) => c.includes('run') && c.includes('box'))!;
    expect(box).toContain('AIRLOCK_AGENT_PK');
    const everything = [...calls.flat(), ...errs, ...readdirSync(join(out, 'r1')).map((f) => readFileSync(join(out, 'r1', f), 'utf8'))]
      .join('\n')
      .toLowerCase();
    expect(everything).not.toContain(KEY.slice(2).toLowerCase());
    expect(everything).not.toContain(DIRECT);
    expect(r.agent.key).toBe(true);
    expect(r.agent.steps[0]?.flow_ids).toEqual([7]);
    expect(r.agent.outer_destinations.by_class['nym-gateway']).toBe(1);
    expect(r.agent.result).toBe('PASS');
  });
});

describe('inBox with an identity', () => {
  it('puts the box address in identity-required mode only while an identity box runs', async () => {
    const { inBox } = await import('../src/stage.js');
    const calls: string[][] = [];
    const clock = { t: Date.now() };
    const d = {
      root: '/repo',
      stateDir: join(mkdtempSync(join(tmpdir(), 'airlock-inbox-')), '.state'),
      control: {
        request: async (m: 'GET' | 'POST' | 'DELETE', path: string) => {
          if (path.startsWith('/identity-required/')) {
            calls.push(['control', m, path]);
            return { status: 200, body: '{"count":1}' };
          }
          return { status: 200, body: '' };
        },
      },
      ensureReady: async () => {},
      err: () => {},
      now: () => clock.t,
      sleep: async (ms: number) => {
        clock.t += ms;
      },
      io: fakeIo(calls, []),
      nymNodes: async () => ['85.17.179.216'],
      resolve: async () => [],
    };
    const o = (env: Record<string, string>) => ({ name: 'n', mounts: [], passByName: [], env, argv: ['true'], timeoutMs: 10_000 });
    // The identities measurement: an identity box, then the default box.
    await inBox(d, o({ AIRLOCK_IDENTITY: 'measure-a' }));
    await inBox(d, o({}));
    const seq = calls
      .filter((c) => c[0] === 'control' || (c[0] === 'docker' && c.includes('compose') && c.includes('run')))
      .map((c) => (c[0] === 'control' ? `${c[1]} ${c[2]}` : c.some((x) => x.startsWith('AIRLOCK_IDENTITY=')) ? 'identity box' : 'default box'));
    expect(seq).toEqual(['POST /identity-required/10.77.0.10', 'identity box', 'DELETE /identity-required/10.77.0.10', 'default box']);
  });
});

describe('runAgent, a re-run of some steps', () => {
  it("a re-run of some steps keeps the earlier run's addresses: only the re-run's own output is scrubbed with the re-run's list", async () => {
    const out = mkdtempSync(join(tmpdir(), 'airlock-agent-'));
    mkdirSync(join(out, 'r2'));
    const resolver = { address: '9.9.9.9', class: 'nym-client-resolver', packets: 22, ports: ['tcp/443'] };
    const earlier = {
      format: 'airlock-agent/1',
      run_id: 'r2',
      code_commit: 'c',
      code_dirty: false,
      images: { exit: null, box: null },
      started: new Date((T - 100) * 1000).toISOString(),
      finished: new Date((T - 50) * 1000).toISOString(),
      mode: 'box',
      node: 'v24.22.1',
      key: true,
      chains: [97],
      result: 'PASS',
      reasons: [],
      summary: { ok: 0, skipped: 1, failed: 0, attempts: 0, failures: 0, timeouts: 0 },
      steps: [{ step: 'mcp-reads', status: 'skipped', reason: 'earlier', calls: [], flow_ids: [], refused: [], other_flow_ids: [], dests: [] }],
      flows: { total: 0, tunnelled: 0, refused: 0, unattributed: [], seq_from: 1, seq_to: 0 },
      outer_destinations: { destinations: [resolver], by_class: { 'nym-client-resolver': 1 }, other: [], result: 'PASS', interface: 'x', classes: {} },
      note: 'n',
    };
    writeFileSync(join(out, 'r2', 'agent.json'), JSON.stringify(earlier));
    const step = {
      step: 'mcp-reads',
      status: 'failed',
      reason: `bound from ${DIRECT}`,
      tx: null,
      chain: 97,
      ms: 1000,
      t: T,
      done: T + 5,
      attempts: 1,
      failures: 1,
      timeouts: 0,
      destinations: ['data-seed-prebsc-1-s1.binance.org:8545'],
      calls: [],
      detail: {},
    };
    const lines = [`STEP ${JSON.stringify(step)}`, 'AGENT {"node":"v24.22.1","chains":[97]}'];
    const flow = {
      t: new Date((T + 1) * 1000).toISOString(),
      id: 7,
      seq: 2,
      proto: 'tcp',
      via: 'transparent',
      host: 'data-seed-prebsc-1-s1.binance.org',
      ip: '15.197.198.189',
      port: 8545,
      verdict: 'tunnelled',
      reason: null,
    };
    const r = await runAgent(deps(out, [], lines, [], flow), { out, id: 'r2', steps: ['mcp-reads'], env: { AIRLOCK_AGENT_PK: KEY } });
    const text = readFileSync(join(out, 'r2', 'agent.json'), 'utf8');
    expect(r.agent.outer_destinations.destinations.map((d) => d.address)).toEqual(['9.9.9.9']);
    expect(text).toContain('9.9.9.9');
    expect(text).not.toContain(DIRECT);
    expect(r.agent.reruns?.[0]?.outer_destinations.destinations.map((d) => d.address)).toEqual(['85.17.179.216']);
    // The record the re-run replaced is kept with it (a report made before the re-run counted it).
    expect(r.agent.reruns?.[0]?.replaced?.map((x) => [x.step, x.status, x.reason])).toEqual([['mcp-reads', 'skipped', 'earlier']]);
    expect(r.agent.steps.map((x) => x.status)).toEqual(['failed']);
  });
});
