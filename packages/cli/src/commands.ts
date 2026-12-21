// The `airlock` commands. Everything they touch (control endpoint, docker,
// clock, output) comes in through `Deps`, so tests run them against a fake
// control endpoint and a recording runner.

import { existsSync, rmSync } from 'node:fs';
import { join } from 'node:path';

import type { Command, Mode } from './args.js';
import { downAll, exitRunning, runBox, runControl, upExit } from './compose.js';
import type { Invocation } from './compose.js';
import { getState } from './control.js';
import type { Control, StateView } from './control.js';
import type { Runner } from './proc.js';

export interface Deps {
  /** Repository root (holds box/compose.yaml). */
  root: string;
  /** Host state directory (default <root>/.airlock): log/ and run/. */
  stateDir: string;
  control: Control;
  runner: Runner;
  /** Standard output: data (flows, status) only. */
  out: (line: string) => void;
  /** Standard error: progress and messages. */
  err: (line: string) => void;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  /** Is stdin a terminal (box commands get a TTY only then). */
  tty: boolean;
  env: Record<string, string | undefined>;
  /** Runs a command on the host (`--proxy-env`). */
  hostRun: (inv: Invocation) => Promise<number>;
  /** An IPv4 address for a name, looked up on the host (survey only). */
  lookup: (name: string) => Promise<string | null>;
}

/** Exit code when the box is asked for while the tunnel is not ready. */
export const EX_NOT_READY = 75;

/** Lines per `/flows` page. */
export const PAGE = 10_000;

export function socketPath(stateDir: string): string {
  return join(stateDir, 'run', 'control.sock');
}

async function isExitRunning(d: Deps): Promise<boolean> {
  const r = await d.runner.run(exitRunning(d.root), 'pipe');
  return r.code === 0 && r.stdout.trim() !== '';
}

/** "12 s (build 8169 ms + first probe 3200 ms)". */
export function setupText(s: StateView): string {
  const probe = s.first_probe_ms ?? 0;
  return `${s.setup_ms + probe} ms (build ${s.setup_ms} ms + first probe ${probe} ms)`;
}

/**
 * Waits until `/state` is ready. Progress goes to stderr. With a pinned exit
 * the tunnel must be that exit. Throws on timeout.
 */
export async function waitReady(d: Deps, timeoutMs: number, pin?: string): Promise<StateView> {
  const deadline = d.now() + timeoutMs;
  let last = '';
  let s: StateView | null = null;
  while (d.now() < deadline) {
    s = await getState(d.control);
    if (s) {
      const line = `exit: ${s.state}${s.error ? ` (${s.error})` : ''}, generation ${s.generation}`;
      if (line !== last) {
        d.err(line);
        last = line;
      }
      if (s.state === 'ready') {
        if (pin && s.ipr_connected && s.ipr_connected !== pin) {
          throw new Error(`exit connected to ${s.ipr_connected}, not the pinned ${pin}`);
        }
        return s;
      }
    }
    await d.sleep(2000);
  }
  const why = s ? `${s.state}${s.error ? `, ${s.error}` : ''}` : 'control endpoint not answering';
  throw new Error(`exit not ready after ${Math.round(timeoutMs / 1000)} s (${why})${pin ? `; the pinned exit ${pin} may be offline` : ''}`);
}

function upTimeoutMs(d: Deps): number {
  const v = Number(d.env['AIRLOCK_UP_TIMEOUT_S'] ?? '');
  return (Number.isFinite(v) && v > 0 ? v : 300) * 1000;
}

/**
 * `airlock up`: start exit alone (removing a stale control socket first,
 * never the socket of a running exit), wait for ready, report the setup
 * time. `say` is where the report goes (stdout for `up`, stderr when `run`
 * starts exit, since stdout belongs to the command).
 */
export async function up(
  d: Deps,
  opts: { build: boolean; ipr?: string; extraEnv?: Record<string, string>; recreate?: boolean },
  say: (line: string) => void,
): Promise<StateView> {
  const sock = socketPath(d.stateDir);
  const running = await isExitRunning(d);
  if (!running && existsSync(sock)) {
    rmSync(sock, { force: true });
    d.err(`removed a stale control socket: ${sock}`);
  }
  const pin = opts.ipr ?? d.env['AIRLOCK_IPR'] ?? '';
  const env: Record<string, string> = { AIRLOCK_IPR: pin, ...opts.extraEnv };
  if (d.env['AIRLOCK_STATE_DIR'] === undefined) env['AIRLOCK_STATE_DIR'] = d.stateDir;
  const started = d.now();
  const r = await d.runner.run(
    upExit(d.root, { build: opts.build, recreate: opts.recreate ?? false, env }),
    'inherit',
  );
  if (r.code !== 0) {
    throw new Error(`docker compose up failed (exit ${r.code})`);
  }
  const s = await waitReady(d, upTimeoutMs(d), pin || undefined);
  say(`ready in ${Math.round((d.now() - started) / 1000)} s; tunnel setup ${setupText(s)}`);
  say(`exit: ${s.ipr_connected ?? 'not reported'}${pin ? ' (pinned)' : ' (chosen by the Nym client)'}`);
  if (s.flowlog_full) {
    d.err('warning: the flow log is full; exit refuses box traffic (flowlog_full) until .airlock/log/flows.jsonl is moved away and exit restarted');
  }
  return s;
}

export async function down(d: Deps): Promise<number> {
  let code = 0;
  for (const inv of downAll(d.root)) {
    const r = await d.runner.run(inv, 'inherit');
    if (r.code !== 0) code = r.code;
  }
  // The containers are gone, so a socket left behind is stale.
  rmSync(socketPath(d.stateDir), { force: true });
  return code;
}

export async function status(d: Deps): Promise<number> {
  const s = await getState(d.control);
  if (!s) {
    d.err('exit is not running (no answer on the control socket); start it with: airlock up');
    return 1;
  }
  d.out(JSON.stringify(s, null, 2));
  return s.state === 'ready' ? 0 : 1;
}

/** Pages `/flows` from `since`; with `follow`, keeps polling every second. */
export async function flows(d: Deps, since: number, follow: boolean): Promise<number> {
  let cursor = since;
  for (;;) {
    const r = await d.control.request('GET', `/flows?since=${cursor}&limit=${PAGE}`);
    if (r.status !== 200) {
      d.err(`GET /flows answered ${r.status}`);
      return 1;
    }
    const lines = r.body.split('\n').filter((l) => l.trim() !== '');
    for (const l of lines) {
      d.out(l);
      const seq = (JSON.parse(l) as { seq: number }).seq;
      if (seq > cursor) cursor = seq;
    }
    if (lines.length >= PAGE) continue;
    if (!follow) return 0;
    await d.sleep(1000);
  }
}

/** Proxy variables for `--proxy-env` (cooperative mode). */
export function proxyEnv(proxy: string): Record<string, string> {
  return {
    HTTP_PROXY: proxy,
    HTTPS_PROXY: proxy,
    ALL_PROXY: proxy,
    http_proxy: proxy,
    https_proxy: proxy,
    all_proxy: proxy,
    NO_PROXY: '',
    no_proxy: '',
    NODE_USE_ENV_PROXY: '1',
    AIRLOCK_RUN_MODE: 'proxy-env',
  };
}

/** `airlock run`: the command's exit code. */
export async function run(d: Deps, mode: Mode, argv: string[]): Promise<number> {
  switch (mode) {
    case 'guard':
      d.err('airlock run --guard: the in-process guard (wrapped fetch/http/net and a socket monitor) is built in Task 5; not available yet');
      return 2;
    case 'proxy-env': {
      const proxy = d.env['AIRLOCK_PROXY'] ?? 'http://127.0.0.1:15002';
      d.err(`airlock: cooperative mode: proxy variables point at ${proxy}; a program that ignores them is not stopped`);
      d.err('airlock: needs an airlock-exit CONNECT listener there (the Docker exit listens on the inner address only)');
      return d.hostRun({ cmd: argv[0] as string, args: argv.slice(1), env: proxyEnv(proxy) });
    }
    case 'control': {
      const r = await d.runner.run(runControl(d.root, argv, d.tty), 'inherit');
      return r.code;
    }
    case 'box': {
      if (!(await isExitRunning(d))) {
        d.err('airlock: exit is not running; starting it');
        await up(d, { build: false }, d.err);
      } else {
        const s = await getState(d.control);
        if (!s || s.state !== 'ready') {
          const why = s ? `${s.state}${s.error ? `, ${s.error}` : ''}` : 'no answer on the control socket';
          d.err(`airlock: refusing to start the box: the tunnel is not ready (${why}). Wait for it with: airlock up`);
          return EX_NOT_READY;
        }
      }
      const env: Record<string, string> = {};
      if (d.env['AIRLOCK_STATE_DIR'] === undefined) env['AIRLOCK_STATE_DIR'] = d.stateDir;
      const inv = runBox(d.root, argv, d.tty);
      const r = await d.runner.run({ ...inv, env }, 'inherit');
      return r.code;
    }
  }
}

export async function dispatch(d: Deps, c: Exclude<Command, { kind: 'help' } | { kind: 'survey' }>): Promise<number> {
  switch (c.kind) {
    case 'up':
      await up(d, c.ipr === undefined ? { build: c.build } : { build: c.build, ipr: c.ipr }, d.out);
      return 0;
    case 'down':
      return down(d);
    case 'status':
      return status(d);
    case 'flows':
      return flows(d, c.since, c.follow);
    case 'run':
      return run(d, c.mode, c.argv);
  }
}
