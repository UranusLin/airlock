// The airlock CLI against a fake control endpoint (an HTTP server on a Unix
// socket in a temporary directory, like exit's) and a runner that records the
// docker commands instead of running them.

import { mkdtempSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { parseArgs, UsageError } from '../src/args.js';
import {
  dispatch,
  down,
  DockerError,
  EX_DOCKER,
  EX_NOT_READY,
  exitCodeFor,
  flows,
  Interrupted,
  NotReadyError,
  run,
  status,
  up,
  socketPath,
} from '../src/commands.js';
import type { Deps } from '../src/commands.js';
import { HELPER_IMAGE } from '../src/compose.js';
import type { Invocation } from '../src/compose.js';
import { ControlError, HelperControl, SocketControl } from '../src/control.js';
import type { Control, StateView } from '../src/control.js';
import { codeFromExit, ttyFor } from '../src/proc.js';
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
    ipr_source: 'sdk_log',
    flowlog_failed: false,
    last_probe_error: null,
    ...over,
  };
}

/** A runner that records invocations; `ps` answers "running" if `running`. */
class FakeRunner implements Runner {
  calls: Invocation[] = [];
  constructor(
    public running = true,
    public boxOutput = '185.1.2.3',
  ) {}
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
  async request(method: 'GET' | 'POST' | 'DELETE', path: string) {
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
    lookup: async () => null,
    onInterrupt: () => () => {},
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
    expect(parseArgs(['run', '--guard', 'doc', '--', 'node', 'a.js'])).toEqual({ kind: 'run', mode: 'guard-doc', argv: ['node', 'a.js'] });
    expect(parseArgs(['run', '--guard', 'strict', '--', 'node', 'a.js'])).toEqual({ kind: 'run', mode: 'guard-strict', argv: ['node', 'a.js'] });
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
    expect(() => parseArgs(['run', '--control', '--guard', 'doc', '--', 'x'])).toThrow(/choose one/);
    expect(() => parseArgs(['run', '--guard', '--', 'x'])).toThrow(/--guard needs doc or strict/);
    expect(() => parseArgs(['run', '--guard', 'loose', '--', 'x'])).toThrow(/--guard needs doc or strict/);
    expect(() => parseArgs(['flows', '--since', '-1'])).toThrow(UsageError);
    expect(() => parseArgs(['survey', '--builds', '0'])).toThrow(/at least 1/);
    expect(() => parseArgs(['up', '--ipr'])).toThrow(/needs a value/);
    expect(() => parseArgs(['frobnicate'])).toThrow(/unknown command/);
    expect(parseArgs(['escape'])).toEqual({ kind: 'escape', modes: ['control', 'guard-doc', 'guard-strict', 'box'], out: 'runs', samples: 3 });
    expect(parseArgs(['escape', '--modes', 'box,guard-strict', '--samples', '4'])).toEqual({
      kind: 'escape',
      modes: ['guard-strict', 'box'],
      out: 'runs',
      samples: 4,
    });
    expect(() => parseArgs(['escape', '--modes', 'box,guard'])).toThrow(/unknown mode guard/);
    expect(() => parseArgs(['escape', '--samples', '0'])).toThrow(/at least 1/);
    expect(parseArgs(['escape', '--redecide', '20261221-102014'])).toEqual({ kind: 'redecide', id: '20261221-102014', out: 'runs' });
    expect(parseArgs(['agent'])).toEqual({ kind: 'agent', out: 'runs' });
    expect(parseArgs(['agent', '--run', '20261221-120000', '--steps', 'evidence,mcp-reads'])).toEqual({
      kind: 'agent',
      out: 'runs',
      id: '20261221-120000',
      steps: ['mcp-reads', 'evidence'],
    });
    expect(() => parseArgs(['agent', '--steps', 'mcp-reads,swap'])).toThrow(/unknown step swap/);
    expect(parseArgs(['agent', '--redecide', '20261221-123738'])).toEqual({ kind: 'agent', out: 'runs', id: '20261221-123738', redecide: true });
    expect(() => parseArgs(['agent', '--run', '../x'])).toThrow(/run id/);
    expect(() => parseArgs(['escape', '--redecide', '../etc'])).toThrow(/run id/);
    expect(() => parseArgs(['escape', '--redecide', 'x', '--modes', 'box'])).toThrow(/--redecide takes no other/);
    // Removed: it could not work as shipped (the exit listens on the inner network only).
    expect(() => parseArgs(['run', '--proxy-env', '--', 'node'])).toThrow(/unknown argument --proxy-env/);
  });
});

describe('airlock run --identity', () => {
  it('parses a label, from the flag only for the box', () => {
    expect(parseArgs(['run', '--identity', 'alice', '--', 'curl', 'x'])).toEqual({ kind: 'run', mode: 'box', argv: ['curl', 'x'], identity: 'alice' });
    expect(() => parseArgs(['run', '--identity', 'Alice', '--', 'x'])).toThrow(/label/);
    expect(() => parseArgs(['run', '--identity', 'default', '--', 'x'])).toThrow(/default/);
    expect(() => parseArgs(['run', '--identity', 'a'.repeat(33), '--', 'x'])).toThrow(/label/);
    expect(() => parseArgs(['run', '--identity', 'a', '--control', '--', 'x'])).toThrow(/box only/);
  });

  it('asks exit for the identity tunnel, waits until it is ready, and passes the identity to the box', async () => {
    const r = new FakeRunner(true);
    let polls = 0;
    const c = new FakeControl((method, path) => {
      if (method === 'POST' && path === '/identity/alice') return { status: 202, body: '{}' };
      polls++;
      const id = {
        state: polls < 3 ? 'connecting' : 'ready',
        setup_ms: 20000,
        first_probe_ms: 3000,
        error: null,
        generation: 1,
        builds: 1,
        build_failures: 0,
        probes_ok: 1,
        probes_failed: 0,
        last_probe_error: null,
        ipr_connected: 'k.e@G2',
        ipr_source: 'sdk_log',
        ready_at: null,
        failed_at: null,
      };
      return json({ ...state(), identities: { alice: id } } as StateView);
    });
    const d = deps({ control: c, runner: r });
    expect(await dispatch(d, { kind: 'run', mode: 'box', argv: ['curl', 'x'], identity: 'alice' })).toBe(0);
    expect(c.log).toContain('POST /identity/alice');
    const a = r.find('run')[0]!.args;
    expect(a).toEqual(expect.arrayContaining(['-e', 'AIRLOCK_IDENTITY=alice']));
    expect(d.errLines.join('\n')).toMatch(/identity alice: ready/);
    expect(d.outLines).toEqual([]);
  });

  it('puts the box address in identity-required mode before the box starts and takes it back after, even when the box fails', async () => {
    const order: string[] = [];
    const r = new FakeRunner(true);
    const runOrig = r.run.bind(r);
    r.run = async (inv: Invocation) => {
      if (inv.args.includes('run')) order.push('box');
      const out = await runOrig(inv);
      return inv.args.includes('run') ? { ...out, code: 3 } : out;
    };
    const id = {
      state: 'ready',
      setup_ms: 1,
      first_probe_ms: 1,
      error: null,
      generation: 1,
      builds: 1,
      build_failures: 0,
      probes_ok: 1,
      probes_failed: 0,
      last_probe_error: null,
      ipr_connected: 'k.e@G2',
      ipr_source: 'sdk_log',
      ready_at: null,
      failed_at: null,
    };
    const c = new FakeControl((method, path) => {
      if (path.startsWith('/identity-required/')) {
        order.push(`${method} ${path}`);
        return { status: 200, body: `{"address":"10.77.0.10","count":${method === 'POST' ? 1 : 0}}` };
      }
      if (method === 'POST' && path === '/identity/alice') return { status: 202, body: '{}' };
      return json({ ...state(), identities: { alice: id } } as StateView);
    });
    const d = deps({ control: c, runner: r });
    expect(await dispatch(d, { kind: 'run', mode: 'box', argv: ['false'], identity: 'alice' })).toBe(3);
    expect(order).toEqual(['POST /identity-required/10.77.0.10', 'box', 'DELETE /identity-required/10.77.0.10']);
    expect(d.errLines.join('\n')).toMatch(/identity_required/);
    expect(d.errLines.join('\n')).toMatch(/not access control/);
  });

  it('starts no box when exit does not confirm identity-required mode', async () => {
    const r = new FakeRunner(true);
    const id = {
      state: 'ready',
      setup_ms: 1,
      first_probe_ms: 1,
      error: null,
      generation: 1,
      builds: 1,
      build_failures: 0,
      probes_ok: 1,
      probes_failed: 0,
      last_probe_error: null,
      ipr_connected: null,
      ipr_source: null,
      ready_at: null,
      failed_at: null,
    };
    const c = new FakeControl((method, path) => {
      if (path.startsWith('/identity-required/')) return { status: 404, body: 'not found' };
      if (method === 'POST' && path === '/identity/alice') return { status: 202, body: '{}' };
      return json({ ...state(), identities: { alice: id } } as StateView);
    });
    const d = deps({ control: c, runner: r });
    await expect(dispatch(d, { kind: 'run', mode: 'box', argv: ['true'], identity: 'alice' })).rejects.toThrow(/identity-required/);
    expect(r.find('run')).toHaveLength(0);
  });

  it('asks again when exit released the slot after a failed first build', async () => {
    const r = new FakeRunner(true);
    let posts = 0;
    let polls = 0;
    const id = {
      state: 'ready',
      setup_ms: 1,
      first_probe_ms: 1,
      error: null,
      generation: 1,
      builds: 2,
      build_failures: 1,
      probes_ok: 1,
      probes_failed: 0,
      last_probe_error: null,
      ipr_connected: null,
      ipr_source: null,
      ready_at: null,
      failed_at: null,
    };
    const c = new FakeControl((method, path) => {
      if (path.startsWith('/identity-required/')) return { status: 200, body: '{"count":1}' };
      if (method === 'POST' && path === '/identity/alice') {
        posts++;
        return { status: 202, body: '{}' };
      }
      if (posts === 1) polls++;
      return json({ ...state(), identities: posts === 1 && polls === 1 ? {} : { alice: id } } as StateView);
    });
    const d = deps({ control: c, runner: r });
    expect(await dispatch(d, { kind: 'run', mode: 'box', argv: ['true'], identity: 'alice' })).toBe(0);
    expect(posts).toBe(2);
    expect(d.errLines.join('\n')).toMatch(/asking again/);
  });

  it('takes AIRLOCK_IDENTITY from the environment, and a refusal by exit means no box', async () => {
    const r = new FakeRunner(true);
    const c = new FakeControl((method, path) =>
      method === 'POST' && path === '/identity/e5' ? { status: 503, body: '{"error":"identity_cap"}' } : json(state()),
    );
    const d = deps({ control: c, runner: r, env: { AIRLOCK_IDENTITY: 'e5' } });
    await expect(dispatch(d, { kind: 'run', mode: 'box', argv: ['true'] })).rejects.toThrow(/identity_cap/);
    expect(r.find('run')).toHaveLength(0);
    expect(exitCodeFor(new NotReadyError('x'))).toBe(EX_NOT_READY);
  });

  it('without an identity the box gets no identity setting (unchanged)', async () => {
    const r = new FakeRunner(true);
    const d = deps({ control: new FakeControl(() => json(state())), runner: r });
    await dispatch(d, { kind: 'run', mode: 'box', argv: ['true'] });
    expect(r.find('run')[0]!.args.join(' ')).not.toContain('AIRLOCK_IDENTITY');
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
    // Every compose call gets the absolute state directory.
    for (const c of r.calls) expect(c.env?.['AIRLOCK_STATE_DIR']).toBe(d.stateDir);
  });

  it("passes the command's exit code through, and a Docker failure is 70", async () => {
    const r = new FakeRunner(true);
    const real = r.run.bind(r);
    r.run = async (inv) => (inv.args.includes('run') ? { code: 42, stdout: '', stderr: '' } : real(inv));
    const d = deps({ control: new FakeControl(() => json(state())), runner: r });
    expect(await run(d, 'box', ['sh', '-c', 'exit 42'])).toBe(42);
    const broken = new FakeRunner(true);
    broken.run = async (inv) => {
      broken.calls.push(inv);
      return { code: 1, stdout: '', stderr: 'Cannot connect to the Docker daemon' };
    };
    const d2 = deps({ control: new FakeControl(() => json(state())), runner: broken });
    await expect(run(d2, 'box', ['true'])).rejects.toBeInstanceOf(DockerError);
    expect(exitCodeFor(new DockerError('x'))).toBe(EX_DOCKER);
    expect(EX_DOCKER).toBe(70);
    expect(exitCodeFor(new NotReadyError('x'))).toBe(EX_NOT_READY);
    expect(exitCodeFor(new Interrupted('SIGINT'))).toBe(130);
    expect(exitCodeFor(new Interrupted('SIGTERM'))).toBe(143);
    expect(exitCodeFor(new Error('x'))).toBe(1);
  });

  it('maps a child killed by a signal to 128+n and asks for a TTY only with both ends on one', () => {
    expect(codeFromExit(3, null)).toBe(3);
    expect(codeFromExit(null, 'SIGINT')).toBe(130);
    expect(codeFromExit(null, 'SIGKILL')).toBe(137);
    expect(codeFromExit(null, 'SIGTERM')).toBe(143);
    expect(ttyFor(true, true)).toBe(true);
    expect(ttyFor(true, false)).toBe(false);
    expect(ttyFor(false, true)).toBe(false);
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
    expect(d.errLines.join('\n'), 'a banner says the run is not tunnelled').toMatch(/NOT tunnelled/);
  });

  it('runs --guard doc with the documented check preloaded, and says it detects and stops nothing', async () => {
    const r = new FakeRunner(false);
    const d = deps({ control: new FakeControl(() => json(state())), runner: r });
    expect(await run(d, 'guard-doc', ['node', 'agent.js'])).toBe(0);
    const a = r.find('run')[0]!.args;
    expect(a.join(' ')).toContain('box/compose.escape.yaml');
    expect(a).toEqual(expect.arrayContaining(['-e', 'AIRLOCK_RUN_MODE=guard-doc', '-e', 'NODE_OPTIONS=--import=/opt/airlock/escape/guard-doc.ts']));
    expect(a.slice(-2)).toEqual(['node', 'agent.js']);
    const banner = d.errLines.join('\n');
    expect(banner).toMatch(/NOT tunnelled by Airlock/);
    expect(banner).toMatch(/detects/);
    expect(banner).toMatch(/stops none/);
    expect(banner).toMatch(/main thread/);
    expect(banner).not.toMatch(/refused|routed through the mixnet by the guard/);
  });

  it('runs --guard strict with the enforcing port preloaded, and says which threads it covers', async () => {
    const r = new FakeRunner(false);
    const d = deps({ control: new FakeControl(() => json(state())), runner: r });
    expect(await run(d, 'guard-strict', ['node', 'agent.js'])).toBe(0);
    const a = r.find('run')[0]!.args;
    expect(a).toEqual(expect.arrayContaining(['-e', 'AIRLOCK_RUN_MODE=guard-strict', '-e', 'NODE_OPTIONS=--import=/opt/airlock/escape/guard-strict.ts']));
    const banner = d.errLines.join('\n');
    expect(banner).toMatch(/NOT tunnelled by Airlock/);
    expect(banner).toMatch(/worker threads/);
    expect(banner).toMatch(/refused/);
    expect(banner).toMatch(/not covered: child processes that are not Node .*UDP/);
    // The old banner said other threads were not covered; the strict guard covers them.
    expect(banner).not.toMatch(/does not cover child processes, UDP or other threads/);
  });
});

describe('airlock up', () => {
  it('removes a control socket that refuses connections, waits for ready and prints the setup time', async () => {
    const r = new FakeRunner(false);
    let polls = 0;
    const c = new FakeControl(() => {
      polls++;
      if (polls === 1) throw new ControlError('refused', 'connection refused');
      return polls < 4 ? json(state({ state: 'connecting' })) : json(state());
    });
    const d = deps({ control: c, runner: r });
    writeFileSync(socketPath(d.stateDir), '');
    await up(d, { build: true }, d.out);
    expect(existsSync(socketPath(d.stateDir))).toBe(false);
    expect(r.find('up')[0]!.args).toContain('--build');
    expect(d.outLines.join('\n')).toMatch(/tunnel setup 11000 ms \(build 8000 ms \+ first probe 3000 ms\)/);
    expect(d.outLines.join('\n')).toMatch(/Cli.Key@GatewayOne/);
  });

  it('never removes a socket that answers, even when compose says exit is not running', async () => {
    const r = new FakeRunner(false);
    const d = deps({ control: new FakeControl(() => json(state())), runner: r });
    writeFileSync(socketPath(d.stateDir), '');
    await up(d, { build: false }, d.out);
    expect(existsSync(socketPath(d.stateDir))).toBe(true);
  });

  it('keeps the socket when it cannot tell (the helper container itself failed)', async () => {
    const r = new FakeRunner(true);
    let first = true;
    const c = new FakeControl(() => {
      if (first) {
        first = false;
        throw new ControlError('unknown', 'docker: image not found');
      }
      return json(state());
    });
    const d = deps({ control: c, runner: r });
    writeFileSync(socketPath(d.stateDir), '');
    await up(d, { build: false }, d.out);
    expect(existsSync(socketPath(d.stateDir))).toBe(true);
    expect(d.errLines.join('\n')).toMatch(/could not tell/);
  });

  it('passes a pinned exit and fails if it never becomes ready', async () => {
    const r = new FakeRunner(false);
    const c = new FakeControl(() => json(state({ state: 'failed', error: 'build took longer than 120 s', ipr: 'pin.key@gw' })));
    const d = deps({ control: c, runner: r, env: { AIRLOCK_UP_TIMEOUT_S: '20' } });
    await expect(up(d, { build: false, ipr: 'pin.key@gw' }, d.out)).rejects.toThrow(/pinned exit pin.key@gw may be offline/);
    expect(r.find('up')[0]!.env).toMatchObject({ AIRLOCK_IPR: 'pin.key@gw' });
  });

  it('a pinned exit must be the one connected, and confirmed', async () => {
    const r = new FakeRunner(false);
    const c = new FakeControl(() => json(state({ ipr_connected: 'other.key@gw2' })));
    const d = deps({ control: c, runner: r });
    await expect(up(d, { build: false, ipr: 'pin.key@gw' }, d.out)).rejects.toThrow(/not the pinned/);
    for (const over of [
      { ipr_connected: null, ipr_source: 'unknown' as const },
      { ipr_connected: 'pin.key@gw', ipr_source: 'unknown' as const },
    ]) {
      const c2 = new FakeControl(() => json(state(over)));
      const d2 = deps({ control: c2, runner: new FakeRunner(false) });
      await expect(up(d2, { build: false, ipr: 'pin.key@gw' }, d2.out)).rejects.toThrow(/could not be confirmed/);
    }
  });
});

describe('airlock down', () => {
  it('removes the socket only when compose down succeeded', async () => {
    const ok = new FakeRunner(true);
    const d = deps({ control: new FakeControl(() => json(state())), runner: ok });
    writeFileSync(socketPath(d.stateDir), '');
    expect(await down(d)).toBe(0);
    expect(existsSync(socketPath(d.stateDir))).toBe(false);
    for (const c of ok.calls) expect(c.env?.['AIRLOCK_STATE_DIR']).toBe(d.stateDir);

    const bad = new FakeRunner(true);
    bad.run = async (inv) => {
      bad.calls.push(inv);
      return { code: 1, stdout: '', stderr: 'boom' };
    };
    const d2 = deps({ control: new FakeControl(() => json(state())), runner: bad });
    writeFileSync(socketPath(d2.stateDir), '');
    expect(await down(d2)).not.toBe(0);
    expect(existsSync(socketPath(d2.stateDir))).toBe(true);
    expect(d2.errLines.join('\n')).toMatch(/kept/);
  });
});

describe('airlock flows', () => {
  it('pages with the seq cursor', async () => {
    const lines = (from: number, n: number) => Array.from({ length: n }, (_, i) => JSON.stringify({ seq: from + i, id: from + i })).join('\n');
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
    const h = new HelperControl(r, '/s', '10001');
    expect(await h.request('GET', '/state')).toEqual({ status: 200, body: '{"state":"ready"}' });
    const a = r.calls[0]!.args;
    expect(a).toEqual(expect.arrayContaining(['run', '--rm', '--network', 'none', '-v', '/s/run:/run/airlock']));
    expect(a).toEqual(expect.arrayContaining(['--pull', 'never', '--cap-drop', 'ALL', '--read-only', '--user', '10001:10001']));
    expect(HELPER_IMAGE).toBe('docker.io/library/airlock-box:dev');
    expect(a).toContain(HELPER_IMAGE);
    expect(a.at(-1)).toBe('http://exit/state');
  });

  it('tells a socket nobody listens on from a helper that failed', async () => {
    const r = new FakeRunner();
    r.run = async () => ({ code: 7, stdout: '\n000', stderr: "curl: (7) Couldn't connect to server" });
    await expect(new HelperControl(r, '/s', '10001').request('GET', '/state')).rejects.toMatchObject({ kind: 'refused' });
    r.run = async () => ({ code: 125, stdout: '', stderr: 'Unable to find image' });
    await expect(new HelperControl(r, '/s', '10001').request('GET', '/state')).rejects.toMatchObject({ kind: 'unknown' });
    const dir = mkdtempSync(join(tmpdir(), 'airlock-sock-'));
    await expect(new SocketControl(join(dir, 'none.sock')).request('GET', '/state')).rejects.toMatchObject({ kind: 'refused' });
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
    expect(
      r.calls.filter((x) => x.args.includes('down')),
      'cleaned up',
    ).toHaveLength(2);
  });

  /** A control endpoint where every build goes ready and every probe passes; `onStart(n)` runs at the n-th start. */
  function simpleControl(onStart: (n: number) => void = () => {}) {
    let gen = 1;
    let starts = 0;
    return new FakeControl((m, path) => {
      if (m === 'POST' && path === '/tunnel/stop') return json(state({ state: 'failed', error: 'stopped', generation: ++gen }));
      if (m === 'POST' && path === '/tunnel/start') {
        starts++;
        onStart(starts);
        return json(state({ state: 'connecting', generation: ++gen }));
      }
      if (m === 'POST' && path === '/probe') return json({ ok: true, ms: 900, generation: gen, error: null });
      return json(state({ generation: gen }));
    });
  }
  const restoreCalls = (r: FakeRunner) => r.find('up').filter((c) => c.env?.['AIRLOCK_PROBE_INTERVAL_MS'] !== '0');

  it('--keep restores the normal probe interval instead of tearing exit down', async () => {
    const r = new FakeRunner(false);
    const out = mkdtempSync(join(tmpdir(), 'airlock-runs-'));
    const d = deps({ control: simpleControl(), runner: r });
    await survey(d, { builds: 1, watchS: 20, everyS: 10, out, keep: true });
    expect(r.find('down')).toHaveLength(0);
    const restore = restoreCalls(r);
    expect(restore).toHaveLength(1);
    expect(restore[0]!.env).toMatchObject({ AIRLOCK_PROBE_INTERVAL_MS: '30000' });
    expect(restore[0]!.args).toContain('--force-recreate');
  });

  it('says so before recreating an exit it did not start, and restores it afterwards', async () => {
    const r = new FakeRunner(true);
    const out = mkdtempSync(join(tmpdir(), 'airlock-runs-'));
    const d = deps({ control: simpleControl(), runner: r });
    await survey(d, { builds: 1, watchS: 20, everyS: 10, out, keep: false });
    expect(d.errLines.join('\n')).toMatch(/already running.*not started by this survey/);
    expect(r.find('down'), 'an exit it did not start is not torn down').toHaveLength(0);
    expect(restoreCalls(r)).toHaveLength(1);
  });

  it('an interrupt writes what it has, tears down the exit it started, and ends 130', async () => {
    const r = new FakeRunner(false);
    const out = mkdtempSync(join(tmpdir(), 'airlock-runs-'));
    let fire: ((sig: NodeJS.Signals) => void) | undefined;
    const d = deps({
      control: simpleControl((n) => {
        if (n === 2) fire?.('SIGINT');
      }),
      runner: r,
      onInterrupt: (h) => {
        fire = h;
        return () => {
          fire = undefined;
        };
      },
    });
    const err = await survey(d, { builds: 3, watchS: 20, everyS: 10, out, keep: false }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Interrupted);
    expect(exitCodeFor(err)).toBe(130);
    expect(r.find('down')).toHaveLength(2);
    const dir = join(out, readdirSync(out)[0]!);
    const saved = JSON.parse(readFileSync(join(dir, 'survey.json'), 'utf8'));
    expect(saved.complete).toBe(false);
    expect(saved.stopped).toMatch(/SIGINT/);
    expect(saved.rows.length).toBeGreaterThanOrEqual(1);
    expect(fire, 'the handler is removed').toBeUndefined();
  });

  it('a crash still tears down and keeps the rows written so far', async () => {
    const r = new FakeRunner(false);
    const out = mkdtempSync(join(tmpdir(), 'airlock-runs-'));
    const d = deps({
      control: simpleControl((n) => {
        if (n === 2) throw new Error('control endpoint exploded');
      }),
      runner: r,
    });
    await expect(survey(d, { builds: 3, watchS: 20, everyS: 10, out, keep: false })).rejects.toThrow(/exploded/);
    expect(r.find('down')).toHaveLength(2);
    const dir = join(out, readdirSync(out)[0]!);
    const saved = JSON.parse(readFileSync(join(dir, 'survey.json'), 'utf8'));
    expect(saved.rows).toHaveLength(1);
    expect(saved.complete).toBe(false);
    expect(readFileSync(join(dir, 'survey.md'), 'utf8')).toMatch(/incomplete/);
  });

  it("reads the neutral request's stage from curl", () => {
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
      build: 1,
      started: '',
      outcome: 'ready',
      ipr: null,
      gateway: null,
      generation: 1,
      error: null,
      setup_ms: 1,
      first_probe_ms: 1,
      exit_ip: null,
      watch_s: 40,
      replaced: false,
      survived: false,
      probes: [
        { t_s: 10, ok: true, ms: 1, error: null },
        { t_s: 20, ok: false, ms: 1, error: 'tcp x: refused' },
        { t_s: 30, ok: true, ms: 1, error: null },
        { t_s: 40, ok: false, ms: 1, error: 'timeout at tls x after 12000 ms' },
        { t_s: 50, ok: false, ms: 1, error: 'tcp x: refused' },
      ],
      neutral: [],
      neutral_ok: 0,
      neutral_by_ip: [],
      neutral_by_ip_ok: 0,
      probe_failures_by_stage: {},
      doh_failed_neutral_ok: 0,
      probes_ok: 0,
      probes_failed: 0,
      first_failure_s: null,
      first_double_failure_s: null,
    });
    expect(row.first_failure_s).toBe(20);
    expect(row.first_double_failure_s).toBe(50);
    expect(row.probes_ok).toBe(2);
    expect(row.probe_failures_by_stage).toEqual({ tcp: 2, 'timeout at tls': 1 });
    expect(
      markdown({
        mode: 'box',
        kind: 'tunnel-survival-survey',
        complete: true,
        stopped: null,
        started: 's',
        finished: 'f',
        builds: 1,
        watch_s: 50,
        every_s: 10,
        ipr_pinned: null,
        neutral_ip: null,
        probe: 'p',
        note: 'n',
        rows: [row],
      }),
    ).toMatch(/2\/5 \| - \| - \| 20 \| 50 \|/);
    expect(runId(Date.UTC(2026, 11, 21, 4, 41, 12))).toBe('20261221-044112');
  });
});
