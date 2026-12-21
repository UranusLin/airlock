// The airlock CLI against a fake control endpoint (an HTTP server on a Unix
// socket in a temporary directory, like exit's) and a runner that records the
// docker commands instead of running them.

import { mkdtempSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { parseArgs, UsageError } from '../src/args.js';
import { EX_NOT_READY, flows, proxyEnv, run, status, up, socketPath } from '../src/commands.js';
import type { Deps } from '../src/commands.js';
import type { Invocation } from '../src/compose.js';
import { HelperControl, SocketControl } from '../src/control.js';
import type { Control, StateView } from '../src/control.js';
import type { Runner } from '../src/proc.js';
import { finishRow, markdown, neutralResult, runId, survey } from '../src/survey.js';
import type { SurveyRow } from '../src/survey.js';

function state(over: Partial<StateView> = {}): StateView {
  return {
    state: 'ready',
    setup_ms: 8000,
    first_probe_ms: 3000,
    exit_ip: null,
    ipr: 'auto',
    error: null,
    probes_ok: 1,
    probes_failed: 0,
    last_probe_ms: 3000,
    flowlog_errors: 0,
    generation: 1,
    flowlog_full: false,
    flowlog_dropped: 0,
    suppressed: {},
    aaaa_empty: 0,
    ipr_connected: 'Cli.Key@GatewayOne',
    last_probe_error: null,
    ...over,
  };
}

/** A runner that records invocations; `ps` answers "running" if `running`. */
class FakeRunner implements Runner {
  calls: Invocation[] = [];
  constructor(public running = true, public boxOutput = '185.1.2.3') {}
  async run(inv: Invocation) {
    this.calls.push(inv);
    const a = inv.args;
    if (a.includes('ps')) return { code: 0, stdout: this.running ? 'abc123\n' : '', stderr: '' };
    if (a.includes('up')) {
      this.running = true;
      return { code: 0, stdout: '', stderr: '' };
    }
    if (a.includes('run') && a.join(' ').includes('eth_chainId')) {
      return this.neutral();
    }
    if (a.includes('run') && a.includes('curl')) return { code: 0, stdout: this.boxOutput, stderr: '' };
    return { code: 0, stdout: '', stderr: '' };
  }
  neutral = () => ({ code: 0, stdout: '{"jsonrpc":"2.0","id":1,"result":"0x61"}\n200 0.002 0.800 2.100 3.400', stderr: '' });
  find(word: string): Invocation[] {
    return this.calls.filter((c) => c.args.includes(word));
  }
}

/** A scripted control endpoint, called in-process. */
class FakeControl implements Control {
  log: string[] = [];
  constructor(public handler: (method: string, path: string) => { status: number; body: string }) {}
  async request(method: 'GET' | 'POST', path: string) {
    this.log.push(`${method} ${path}`);
    return this.handler(method, path);
  }
}

function deps(over: Partial<Deps> & { control: Control; runner: Runner }): Deps & { outLines: string[]; errLines: string[] } {
  const outLines: string[] = [];
  const errLines: string[] = [];
  let clock = 1_800_000_000_000;
  const stateDir = mkdtempSync(join(tmpdir(), 'airlock-cli-'));
  mkdirSync(join(stateDir, 'run'), { recursive: true });
  return {
    root: '/repo',
    stateDir,
    out: (l) => outLines.push(l),
    err: (l) => errLines.push(l),
    sleep: async (ms) => {
      clock += ms;
    },
    now: () => clock,
    tty: false,
    env: {},
    hostRun: async () => 0,
    lookup: async () => null,
    outLines,
    errLines,
    ...over,
  };
}

const json = (v: unknown) => ({ status: 200, body: JSON.stringify(v) });

describe('argument parsing', () => {
  it('parses every command', () => {
    expect(parseArgs([])).toEqual({ kind: 'help' });
    expect(parseArgs(['up'])).toEqual({ kind: 'up', build: false });
    expect(parseArgs(['up', '--build', '--ipr', 'a.b@c'])).toEqual({ kind: 'up', build: true, ipr: 'a.b@c' });
    expect(parseArgs(['flows', '--since', '42', '--follow'])).toEqual({ kind: 'flows', since: 42, follow: true });
    expect(parseArgs(['run', '--', 'curl', '-s', 'https://x'])).toEqual({
      kind: 'run',
      mode: 'box',
      argv: ['curl', '-s', 'https://x'],
    });
    expect(parseArgs(['run', '--control', '--', 'sh', '-c', 'echo --guard'])).toEqual({
      kind: 'run',
      mode: 'control',
      argv: ['sh', '-c', 'echo --guard'],
    });
    expect(parseArgs(['run', '--proxy-env', '--', 'node']).kind).toBe('run');
    expect(parseArgs(['survey', '--builds', '12', '--watch', '60', '--every', '5'])).toEqual({
      kind: 'survey',
      builds: 12,
      watchS: 60,
      everyS: 5,
      out: 'runs',
      keep: false,
    });
  });

  it('refuses bad arguments with the flag named', () => {
    expect(() => parseArgs(['run', 'curl'])).toThrow(/after --/);
    expect(() => parseArgs(['run', '--'])).toThrow(/no command/);
    expect(() => parseArgs(['run', '--control', '--guard', '--', 'x'])).toThrow(/choose one/);
    expect(() => parseArgs(['flows', '--since', '-1'])).toThrow(UsageError);
    expect(() => parseArgs(['survey', '--builds', '0'])).toThrow(/at least 1/);
    expect(() => parseArgs(['up', '--ipr'])).toThrow(/needs a value/);
    expect(() => parseArgs(['frobnicate'])).toThrow(/unknown command/);
  });
});

describe('airlock run', () => {
  it('runs the command once in the box, as a fresh container, with the mode recorded', async () => {
    const r = new FakeRunner(true);
    const d = deps({ control: new FakeControl(() => json(state())), runner: r });
    const code = await run(d, 'box', ['curl', '-s', 'https://api.ipify.org']);
    expect(code).toBe(0);
    const box = r.find('run');
    expect(box).toHaveLength(1);
    const a = box[0]!.args;
    expect(a.join(' ')).toContain('box/compose.yaml');
    expect(a).toEqual(expect.arrayContaining(['run', '--rm', '--no-deps', '-T', '-e', 'AIRLOCK_RUN_MODE=box']));
    expect(a.slice(-4)).toEqual(['box', 'curl', '-s', 'https://api.ipify.org']);
    expect(r.calls.some((c) => c.args.includes('exec'))).toBe(false);
    expect(d.outLines, 'stdout belongs to the command').toEqual([]);
  });

  it('refuses to start the box while the tunnel is not ready', async () => {
    const r = new FakeRunner(true);
    const c = new FakeControl(() => json(state({ state: 'connecting', error: null })));
    const d = deps({ control: c, runner: r });
    expect(await run(d, 'box', ['true'])).toBe(EX_NOT_READY);
    expect(r.find('run')).toHaveLength(0);
    expect(d.errLines.join('\n')).toMatch(/not ready \(connecting\)/);
  });

  it('starts exit alone first when it is not running', async () => {
    const r = new FakeRunner(false);
    const d = deps({ control: new FakeControl(() => json(state())), runner: r });
    expect(await run(d, 'box', ['true'])).toBe(0);
    const order = r.calls.map((c) => (c.args.includes('up') ? 'up' : c.args.includes('run') ? 'run' : 'other'));
    expect(order.filter((o) => o !== 'other')).toEqual(['up', 'run']);
    expect(r.find('up')[0]!.args.at(-1)).toBe('exit');
    expect(d.outLines).toEqual([]);
  });

  it('runs the control in the control project with its mode', async () => {
    const r = new FakeRunner(false);
    const d = deps({ control: new FakeControl(() => json(state())), runner: r });
    expect(await run(d, 'control', ['curl', 'https://x'])).toBe(0);
    const a = r.find('run')[0]!.args;
    expect(a.join(' ')).toContain('box/compose.control.yaml');
    expect(a).toContain('AIRLOCK_RUN_MODE=control');
    expect(a).not.toContain('--no-deps');
    expect(r.find('up'), 'the control needs no exit').toHaveLength(0);
  });

  it('--guard is a clear stub until Task 5', async () => {
    const r = new FakeRunner(true);
    const d = deps({ control: new FakeControl(() => json(state())), runner: r });
    expect(await run(d, 'guard', ['true'])).toBe(2);
    expect(d.errLines.join('\n')).toMatch(/Task 5/);
    expect(r.calls).toHaveLength(0);
  });

  it('--proxy-env runs on the host with the proxy variables and its mode', async () => {
    const seen: Invocation[] = [];
    const r = new FakeRunner(true);
    const d = deps({
      control: new FakeControl(() => json(state())),
      runner: r,
      env: { AIRLOCK_PROXY: 'http://127.0.0.1:25002' },
      hostRun: async (inv) => {
        seen.push(inv);
        return 7;
      },
    });
    expect(await run(d, 'proxy-env', ['node', 'agent.js'])).toBe(7);
    expect(seen[0]!.cmd).toBe('node');
    expect(seen[0]!.env).toMatchObject({ HTTPS_PROXY: 'http://127.0.0.1:25002', AIRLOCK_RUN_MODE: 'proxy-env', NODE_USE_ENV_PROXY: '1' });
    expect(proxyEnv('p').ALL_PROXY).toBe('p');
  });
});

describe('airlock up', () => {
  it('removes a stale control socket, waits for ready and prints the setup time', async () => {
    const r = new FakeRunner(false);
    let polls = 0;
    const c = new FakeControl(() => {
      polls++;
      return polls < 3 ? json(state({ state: 'connecting' })) : json(state());
    });
    const d = deps({ control: c, runner: r });
    writeFileSync(socketPath(d.stateDir), '');
    await up(d, { build: true }, d.out);
    expect(existsSync(socketPath(d.stateDir))).toBe(false);
    expect(r.find('up')[0]!.args).toContain('--build');
    expect(d.outLines.join('\n')).toMatch(/tunnel setup 11000 ms \(build 8000 ms \+ first probe 3000 ms\)/);
    expect(d.outLines.join('\n')).toMatch(/Cli.Key@GatewayOne/);
  });

  it('never removes the socket of a running exit', async () => {
    const r = new FakeRunner(true);
    const d = deps({ control: new FakeControl(() => json(state())), runner: r });
    writeFileSync(socketPath(d.stateDir), '');
    await up(d, { build: false }, d.out);
    expect(existsSync(socketPath(d.stateDir))).toBe(true);
  });

  it('passes a pinned exit and fails if it never becomes ready', async () => {
    const r = new FakeRunner(false);
    const c = new FakeControl(() => json(state({ state: 'failed', error: 'build took longer than 120 s', ipr: 'pin.key@gw' })));
    const d = deps({ control: c, runner: r, env: { AIRLOCK_UP_TIMEOUT_S: '20' } });
    await expect(up(d, { build: false, ipr: 'pin.key@gw' }, d.out)).rejects.toThrow(/pinned exit pin.key@gw may be offline/);
    expect(r.find('up')[0]!.env).toMatchObject({ AIRLOCK_IPR: 'pin.key@gw' });
  });

  it('a pinned exit must be the one connected', async () => {
    const r = new FakeRunner(false);
    const c = new FakeControl(() => json(state({ ipr_connected: 'other.key@gw2' })));
    const d = deps({ control: c, runner: r });
    await expect(up(d, { build: false, ipr: 'pin.key@gw' }, d.out)).rejects.toThrow(/not the pinned/);
  });
});

describe('airlock flows', () => {
  it('pages with the seq cursor', async () => {
    const lines = (from: number, n: number) =>
      Array.from({ length: n }, (_, i) => JSON.stringify({ seq: from + i, id: from + i })).join('\n');
    const c = new FakeControl((_m, path) => {
      const since = Number(new URL(`http://x${path}`).searchParams.get('since'));
      if (since === 5) return { status: 200, body: `${lines(6, 10_000)}\n` };
      if (since === 10_005) return { status: 200, body: `${lines(10_006, 3)}\n` };
      return { status: 200, body: '' };
    });
    const d = deps({ control: c, runner: new FakeRunner() });
    expect(await flows(d, 5, false)).toBe(0);
    expect(d.outLines).toHaveLength(10_003);
    expect(c.log).toEqual(['GET /flows?since=5&limit=10000', 'GET /flows?since=10005&limit=10000']);
  });
});

describe('the control endpoint', () => {
  let server: Server | undefined;
  afterEach(() => server?.close());

  it('is reached over its Unix socket (Linux) and status prints /state', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'airlock-sock-'));
    const sock = join(dir, 'c.sock');
    server = createServer((req, res) => {
      res.writeHead(req.url === '/state' && req.method === 'GET' ? 200 : 404, { 'content-type': 'application/json' });
      res.end(req.url === '/state' ? JSON.stringify(state({ generation: 9 })) : 'no');
    });
    await new Promise<void>((r) => server!.listen(sock, r));
    const control = new SocketControl(sock);
    const d = deps({ control, runner: new FakeRunner() });
    expect(await status(d)).toBe(0);
    expect(JSON.parse(d.outLines.join('\n')).generation).toBe(9);
    expect((await control.request('POST', '/nope')).status).toBe(404);
  });

  it('on macOS goes through a container with no network', async () => {
    const r = new FakeRunner();
    r.run = async (inv) => {
      r.calls.push(inv);
      return { code: 0, stdout: '{"state":"ready"}\n200', stderr: '' };
    };
    const h = new HelperControl(r, '/s');
    expect(await h.request('GET', '/state')).toEqual({ status: 200, body: '{"state":"ready"}' });
    const a = r.calls[0]!.args;
    expect(a).toEqual(expect.arrayContaining(['run', '--rm', '--network', 'none', '-v', '/s/run:/run/airlock']));
    expect(a.at(-1)).toBe('http://exit/state');
  });
});

describe('airlock survey', () => {
  it('records each build: exit, setup, probes, survival; failed builds are rows too', async () => {
    let gen = 1;
    let phase: 'ready' | 'failed' = 'ready';
    const builds = [
      { ipr: 'a.key@GatewayAAAA', ready: true, probeFails: [] as number[] },
      { ipr: 'b.key@GatewayBBBB', ready: false, probeFails: [] },
      { ipr: 'c.key@GatewayCCCC', ready: true, probeFails: [3, 4] },
    ];
    let b = -1;
    let probe = 0;
    const c = new FakeControl((m, path) => {
      const cur = builds[b];
      if (m === 'POST' && path === '/tunnel/stop') return json(state({ state: 'failed', error: 'stopped', generation: ++gen }));
      if (m === 'POST' && path === '/tunnel/start') {
        b++;
        probe = 0;
        gen++;
        phase = builds[b]!.ready ? 'ready' : 'failed';
        return json(state({ state: 'connecting', generation: gen, ipr_connected: null }));
      }
      if (m === 'POST' && path === '/probe') {
        probe++;
        const ok = !cur!.probeFails.includes(probe);
        return json({ ok, ms: 900, generation: gen, error: ok ? null : 'dns dns10.quad9.net: answered REFUSED' });
      }
      if (b < 0) return json(state());
      return json(
        state({
          state: phase,
          error: phase === 'failed' ? 'probe_failed' : null,
          generation: gen,
          ipr_connected: cur!.ipr,
          first_probe_ms: phase === 'failed' ? 10_001 : 2500,
          last_probe_error: phase === 'failed' ? 'timeout at tls cloudflare-dns.com after 20000 ms' : null,
        }),
      );
    });
    const r = new FakeRunner(false, '185.9.9.9');
    const out = mkdtempSync(join(tmpdir(), 'airlock-runs-'));
    const d = deps({ control: c, runner: r, lookup: async () => '104.20.9.9' });
    const { dir, result } = await survey(d, { builds: 3, watchS: 60, everyS: 10, out, keep: false });
    const byIp = r.calls.filter((x) => x.args.includes('--resolve'));
    expect(byIp.length).toBe(12);
    expect(byIp[0]!.args).toContain('bsc-testnet-rpc.publicnode.com:443:104.20.9.9');
    expect(result.neutral_ip).toBe('104.20.9.9');
    expect(r.find('up')[0]!.env).toMatchObject({ AIRLOCK_PROBE_INTERVAL_MS: '0' });
    expect(r.find('up')[0]!.args).toContain('--force-recreate');
    expect(result.mode).toBe('box');
    expect(result.rows.map((x) => x.outcome)).toEqual(['ready', 'probe_failed', 'ready']);
    const [a, bb, cc] = result.rows as [SurveyRow, SurveyRow, SurveyRow];
    expect(a.gateway).toBe('GatewayAAAA');
    expect(a.probes).toHaveLength(6);
    expect(a.survived).toBe(true);
    expect(a.exit_ip).toBe('185.9.9.9');
    expect(bb.gateway).toBe('GatewayBBBB');
    expect(bb.probes).toHaveLength(0);
    expect(bb.error).toBe('probe_failed: timeout at tls cloudflare-dns.com after 20000 ms');
    expect(a.neutral).toHaveLength(6);
    expect(a.neutral_by_ip).toHaveLength(6);
    expect(a.neutral_by_ip_ok).toBe(6);
    expect(a.neutral[0]).toMatchObject({ ok: true, stage: 'ok', http: 200, total_ms: 3400 });
    expect(cc.probes[2]!.error).toBe('dns dns10.quad9.net: answered REFUSED');
    expect(cc.probe_failures_by_stage).toEqual({ dns: 2 });
    expect(cc.doh_failed_neutral_ok).toBe(2);
    expect(cc.first_failure_s).toBe(30);
    expect(cc.first_double_failure_s).toBe(40);
    expect(cc.survived).toBe(false);
    const saved = JSON.parse(readFileSync(join(dir, 'survey.json'), 'utf8'));
    expect(saved.rows).toHaveLength(3);
    const md = readFileSync(join(dir, 'survey.md'), 'utf8');
    expect(md).toMatch(/\| 1 \| GatewayA… \| ready \| 8000 \| 2500 \| 185\.9\.9\.9 \| 6\/6 \| 6\/6 \| 6\/6 \| none \| none \| - \|/);
    expect(md).toMatch(/\| 3 \| GatewayC… .* \| 4\/6 \| 6\/6 \| 6\/6 \| 30 \| 40 \| dns 2 \|/);
    expect(md).toMatch(/Ready: 2\/3/);
    expect(r.calls.filter((x) => x.args.includes('down')), 'cleaned up').toHaveLength(2);
  });

  it('reads the neutral request\'s stage from curl', () => {
    const ok = '{"jsonrpc":"2.0","id":1,"result":"0x61"}\n200 0.002 0.8 2.1 3.4';
    expect(neutralResult(10, 0, ok)).toEqual({ t_s: 10, ok: true, stage: 'ok', curl_exit: 0, http: 200, total_ms: 3400 });
    expect(neutralResult(10, 6, '\n000 0.000 0.000 0.000 8.0').stage).toBe('dns');
    expect(neutralResult(10, 28, '\n000 0.01 0.000 0.000 15.0').stage).toBe('tcp');
    expect(neutralResult(10, 28, '\n000 0.01 0.9 0.000 15.0').stage).toBe('tls');
    expect(neutralResult(10, 35, '\n000 0.01 0.9 0.000 4.0').stage).toBe('tls');
    expect(neutralResult(10, 28, '\n000 0.01 0.9 2.0 15.0').stage).toBe('http');
    expect(neutralResult(10, 0, '{"error":"x"}\n200 0.01 0.9 2.0 3.0')).toMatchObject({ ok: false, stage: 'http' });
  });

  it('derives failure times from the probe series', () => {
    const row = finishRow({
      build: 1, started: '', outcome: 'ready', ipr: null, gateway: null, generation: 1, error: null,
      setup_ms: 1, first_probe_ms: 1, exit_ip: null, watch_s: 40, replaced: false, survived: false,
      probes: [
        { t_s: 10, ok: true, ms: 1, error: null }, { t_s: 20, ok: false, ms: 1, error: 'tcp x: refused' },
        { t_s: 30, ok: true, ms: 1, error: null }, { t_s: 40, ok: false, ms: 1, error: 'timeout at tls x after 12000 ms' },
        { t_s: 50, ok: false, ms: 1, error: 'tcp x: refused' },
      ],
      neutral: [], neutral_ok: 0, neutral_by_ip: [], neutral_by_ip_ok: 0, probe_failures_by_stage: {}, doh_failed_neutral_ok: 0,
      probes_ok: 0, probes_failed: 0, first_failure_s: null, first_double_failure_s: null,
    });
    expect(row.first_failure_s).toBe(20);
    expect(row.first_double_failure_s).toBe(50);
    expect(row.probes_ok).toBe(2);
    expect(row.probe_failures_by_stage).toEqual({ tcp: 2, 'timeout at tls': 1 });
    expect(markdown({
      mode: 'box', kind: 'tunnel-survival-survey', started: 's', finished: 'f', builds: 1, watch_s: 50, every_s: 10,
      ipr_pinned: null, neutral_ip: null, probe: 'p', note: 'n', rows: [row],
    })).toMatch(/2\/5 \| - \| - \| 20 \| 50 \|/);
    expect(runId(Date.UTC(2026, 11, 21, 4, 41, 12))).toBe('20261221-044112');
  });
});
