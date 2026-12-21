// The `airlock` commands. Everything they touch (control endpoint, docker,
// clock, output, signals) comes in through `Deps`, so tests run them against
// a fake control endpoint and a recording runner.
//
// Exit codes: 0 success; a command run in the box (or the control) passes
// its own code through, or 128+n if a signal ended it; 64 usage; 70 Docker
// failed (no daemon, compose error, `docker` missing) before the command
// started; 75 exit is not ready; 128+n `airlock` itself interrupted by
// signal n (survey); 1 anything else.

import { existsSync, rmSync } from 'node:fs';
import { constants } from 'node:os';
import { join } from 'node:path';

import { label } from './args.js';
import type { Command, Mode } from './args.js';
import { downAll, ESCAPE_NETWORK, escapeNetwork, exitRunning, runBox, runControl, runGuard, upExit } from './compose.js';
import type { Invocation, Where } from './compose.js';
import { getState, liveness } from './control.js';
import type { Control, IdentityView, StateView } from './control.js';
import { requireIdentity } from '@airlock/agent';

import { SpawnError } from './proc.js';
import type { Runner, RunResult } from './proc.js';

export interface Deps {
  /** Repository root (holds box/compose.yaml). */
  root: string;
  /** Host state directory, absolute (default <root>/.airlock): log/ and run/. */
  stateDir: string;
  control: Control;
  runner: Runner;
  /** Standard output: data (flows, status) only. */
  out: (line: string) => void;
  /** Standard error: progress and messages. */
  err: (line: string) => void;
  sleep: (ms: number) => Promise<void>;
  now: () => number;
  /** Both stdin and stdout are terminals (box commands get a TTY only then). */
  tty: boolean;
  env: Record<string, string | undefined>;
  /** An IPv4 address for a name, looked up on the host (survey only). */
  lookup: (name: string) => Promise<string | null>;
  /** Calls `handler` on SIGINT/SIGTERM until the returned function is called. */
  onInterrupt: (handler: (sig: NodeJS.Signals) => void) => () => void;
}

/** Exit code when the box is asked for while the tunnel is not ready. */
export const EX_NOT_READY = 75;
/** Exit code when Docker failed before the command could start. */
export const EX_DOCKER = 70;

/** Docker or compose failed (daemon down, compose error, no `docker`). */
export class DockerError extends Error {}
/** exit did not become ready. */
export class NotReadyError extends Error {}
/** `airlock` itself was interrupted by a signal. */
export class Interrupted extends Error {
  constructor(readonly signal: NodeJS.Signals) {
    super(`interrupted by ${signal}`);
  }
}

/** The process exit code for an error that ended a command. */
export function exitCodeFor(e: unknown): number {
  if (e instanceof DockerError || e instanceof SpawnError) return EX_DOCKER;
  if (e instanceof NotReadyError) return EX_NOT_READY;
  if (e instanceof Interrupted) return 128 + (constants.signals[e.signal] ?? 0);
  return 1;
}

/** Lines per `/flows` page. */
export const PAGE = 10_000;

export function socketPath(stateDir: string): string {
  return join(stateDir, 'run', 'control.sock');
}

export function where(d: Deps): Where {
  return { root: d.root, stateDir: d.stateDir };
}

/** Runs a docker command; a failure to start it is a Docker failure. */
async function docker(d: Deps, inv: Invocation, stdio: 'inherit' | 'pipe'): Promise<RunResult> {
  try {
    return await d.runner.run(inv, stdio);
  } catch (e) {
    throw new DockerError(e instanceof Error ? e.message : String(e));
  }
}

/** Is `exit` running, per compose. A failing `compose ps` is a Docker failure. */
export async function isExitRunning(d: Deps): Promise<boolean> {
  const r = await docker(d, exitRunning(where(d)), 'pipe');
  if (r.code !== 0) {
    throw new DockerError(`docker compose ps failed (exit ${r.code}): ${r.stderr.trim()}`);
  }
  return r.stdout.trim() !== '';
}

/** "12 s (build 8169 ms + first probe 3200 ms)". */
export function setupText(s: StateView): string {
  const probe = s.first_probe_ms ?? 0;
  return `${s.setup_ms + probe} ms (build ${s.setup_ms} ms + first probe ${probe} ms)`;
}

/**
 * Waits until `/state` is ready. Progress goes to stderr. With a pinned exit
 * the tunnel must be that exit, confirmed by the SDK's message; anything
 * else fails closed. Throws on timeout.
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
        if (pin) {
          if (s.ipr_source !== 'sdk_log' || !s.ipr_connected) {
            throw new NotReadyError(`the pinned exit ${pin} could not be confirmed (ipr_source ${s.ipr_source ?? 'null'})`);
          }
          if (s.ipr_connected !== pin) {
            throw new NotReadyError(`exit connected to ${s.ipr_connected}, not the pinned ${pin}`);
          }
        }
        return s;
      }
    }
    await d.sleep(2000);
  }
  const why = s ? `${s.state}${s.error ? `, ${s.error}` : ''}` : 'control endpoint not answering';
  throw new NotReadyError(`exit not ready after ${Math.round(timeoutMs / 1000)} s (${why})${pin ? `; the pinned exit ${pin} may be offline` : ''}`);
}

function upTimeoutMs(d: Deps): number {
  const v = Number(d.env['AIRLOCK_UP_TIMEOUT_S'] ?? '');
  return (Number.isFinite(v) && v > 0 ? v : 300) * 1000;
}

/**
 * Removes the control socket only if nothing listens on it (decided by
 * connecting, never from compose). If that cannot be told, it is kept.
 */
async function clearStaleSocket(d: Deps): Promise<void> {
  const sock = socketPath(d.stateDir);
  if (!existsSync(sock)) return;
  const l = await liveness(d.control);
  if (l === 'refused') {
    rmSync(sock, { force: true });
    d.err(`removed a stale control socket (nothing listens on it): ${sock}`);
  } else if (l === 'unknown') {
    d.err(`airlock: could not tell whether ${sock} is stale (the check itself failed); left in place`);
  }
}

/**
 * Starts exit (detached). `recreate` replaces a running exit. Does not
 * wait for ready.
 */
export async function startExit(d: Deps, opts: { build: boolean; ipr?: string; extraEnv?: Record<string, string>; recreate?: boolean }): Promise<string> {
  await clearStaleSocket(d);
  const pin = opts.ipr ?? d.env['AIRLOCK_IPR'] ?? '';
  const env: Record<string, string> = { AIRLOCK_IPR: pin, ...opts.extraEnv };
  const r = await docker(d, upExit(where(d), { build: opts.build, recreate: opts.recreate ?? false, env }), 'inherit');
  if (r.code !== 0) {
    throw new DockerError(`docker compose up failed (exit ${r.code})`);
  }
  return pin;
}

/**
 * `airlock up`: start exit alone (removing a stale control socket first,
 * never one that answers), wait for ready, report the setup time. `say` is
 * where the report goes (stdout for `up`, stderr when `run` starts exit,
 * since stdout belongs to the command).
 */
export async function up(
  d: Deps,
  opts: { build: boolean; ipr?: string; extraEnv?: Record<string, string>; recreate?: boolean },
  say: (line: string) => void,
): Promise<StateView> {
  const started = d.now();
  const pin = await startExit(d, opts);
  const s = await waitReady(d, upTimeoutMs(d), pin || undefined);
  say(`ready in ${Math.round((d.now() - started) / 1000)} s; tunnel setup ${setupText(s)}`);
  say(`exit: ${s.ipr_connected ?? 'not reported'}${pin ? ' (pinned)' : ' (chosen by the Nym client)'}`);
  if (s.flowlog_full) {
    d.err('warning: the flow log is full; exit refuses box traffic (flowlog_full) until .airlock/log/flows.jsonl is moved away and exit restarted');
  }
  if (s.flowlog_failed) {
    d.err('warning: the flow log cannot be written; exit refuses all box traffic (flowlog_failed)');
  }
  return s;
}

/** Stops both projects; the socket is removed only if that worked. */
export async function down(d: Deps): Promise<number> {
  let code = 0;
  for (const inv of downAll(where(d))) {
    const r = await docker(d, inv, 'inherit');
    if (r.code !== 0) code = r.code;
  }
  if (code === 0) {
    rmSync(socketPath(d.stateDir), { force: true });
  } else {
    d.err(`airlock: docker compose down failed (exit ${code}); the control socket is kept`);
  }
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

/** What each guard run does and does not do, said on stderr before it starts. */
export const GUARD_BANNER: Record<'guard-doc' | 'guard-strict', string> = {
  'guard-doc':
    'airlock: GUARD RUN (doc): NOT tunnelled by Airlock; an ordinary network. Every Node process sets up a Nym mix tunnel and runs ' +
    "Nym's documented Node bypass check (net.client.socket): it detects new direct TCP connections from the main thread and stops none " +
    'of them; it does not see UDP, reused sockets, worker threads or child processes. Your requests are not sent through the mixnet ' +
    'unless your program calls mixFetch itself.',
  'guard-strict':
    "airlock: GUARD RUN (strict): NOT tunnelled by Airlock; an ordinary network. Every Node process, main and worker threads, runs Airlock's " +
    "enforcing port of Nym's guard: fetch() in the main thread goes through the mixnet (mixFetch), any other direct TCP connection is " +
    'refused (deny by default; fetch() in a worker thread is refused too), and the documented bypass check reports. ' +
    'Still not covered: child processes that are not Node (curl, Python, Go) and UDP.',
};

/**
 * Makes identity `label`'s tunnel if it has none (`POST /identity/<label>`)
 * and waits until it is ready. Progress on stderr. Throws NotReadyError on
 * a refusal (`bad_identity`, `identity_cap`) or a timeout.
 */
export async function waitIdentity(d: Deps, label: string, timeoutMs: number): Promise<IdentityView> {
  const ask = async (): Promise<void> => {
    const r = await d.control.request('POST', `/identity/${label}`);
    if (r.status !== 202) {
      let why = r.body.trim();
      try {
        why = (JSON.parse(r.body) as { error?: string }).error ?? why;
      } catch {
        // not JSON: keep the text
      }
      throw new NotReadyError(`exit refused identity ${label}: ${why} (HTTP ${r.status})`);
    }
  };
  await ask();
  const deadline = d.now() + timeoutMs;
  let last = '';
  let v: IdentityView | undefined;
  while (d.now() < deadline) {
    v = (await getState(d.control))?.identities?.[label];
    if (!v) {
      // A slot whose first build failed is released by exit: ask again (its
      // earlier attempts stay counted in builds and build_failures).
      d.err(`identity ${label}: not listed (a failed first build releases the slot); asking again`);
      await ask();
    } else {
      const line = `identity ${label}: ${v.state}${v.error ? ` (${v.error})` : ''}, build ${v.builds}`;
      if (line !== last) {
        d.err(line);
        last = line;
      }
      if (v.state === 'ready') return v;
    }
    await d.sleep(2000);
  }
  const why = v ? `${v.state}${v.error ? `, ${v.error}` : ''}` : 'not listed in /state';
  throw new NotReadyError(`identity ${label}'s tunnel not ready after ${Math.round(timeoutMs / 1000)} s (${why})`);
}

/** `airlock run`: the command's exit code. */
export async function run(d: Deps, mode: Mode, argv: string[], identity?: string): Promise<number> {
  switch (mode) {
    case 'guard-doc':
    case 'guard-strict': {
      d.err(GUARD_BANNER[mode]);
      const net = await docker(d, { cmd: 'docker', args: ['network', 'inspect', ESCAPE_NETWORK] }, 'pipe');
      if (net.code !== 0) {
        const made = await docker(d, escapeNetwork(), 'pipe');
        if (made.code !== 0) throw new DockerError(`docker network create failed: ${made.stderr.trim()}`);
      }
      const r = await docker(d, runGuard(where(d), mode === 'guard-doc' ? 'doc' : 'strict', argv, d.tty), 'inherit');
      return r.code;
    }
    case 'control': {
      d.err('airlock: CONTROL RUN: this command is NOT tunnelled; it uses the ordinary network directly');
      const r = await docker(d, runControl(where(d), argv, d.tty), 'inherit');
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
      if (identity === undefined) {
        const r = await docker(d, runBox(where(d), argv, d.tty), 'inherit');
        return r.code;
      }
      const v = await waitIdentity(d, identity, upTimeoutMs(d));
      // Before the box starts: requests from the box address that name no
      // identity are refused (identity_required), not carried by the default
      // tunnel. Taken back when the box has exited (a killed airlock leaves it
      // on until `airlock down`: fail closed).
      let undo: () => Promise<void>;
      try {
        undo = await requireIdentity(d.control);
      } catch (e) {
        throw new NotReadyError((e as Error).message);
      }
      d.err(
        `airlock: identity ${identity}: its own tunnel, exit ${v.ipr_connected ?? 'unknown'}; the box gets proxy settings for it ` +
          'and no default route; requests from the box that name no identity are refused (identity_required). ' +
          'The label is not access control: a program in the box can name another one. DNS through the box resolver uses the default tunnel',
      );
      try {
        const r = await docker(d, runBox(where(d), argv, d.tty, ['-e', `AIRLOCK_IDENTITY=${identity}`]), 'inherit');
        return r.code;
      } finally {
        try {
          await undo();
        } catch (e) {
          d.err(`airlock: could not take back identity-required mode for the box (${(e as Error).message}); it stays on until airlock down`);
        }
      }
    }
  }
}

export async function dispatch(
  d: Deps,
  c: Exclude<
    Command,
    | { kind: 'help' }
    | { kind: 'survey' }
    | { kind: 'escape' }
    | { kind: 'redecide' }
    | { kind: 'agent' }
    | { kind: 'measure' }
    | { kind: 'report' }
    | { kind: 'reproduce' }
  >,
): Promise<number> {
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
    case 'run': {
      let identity = c.identity;
      const fromEnv = d.env['AIRLOCK_IDENTITY'];
      if (identity === undefined && c.mode === 'box' && fromEnv) identity = label(fromEnv);
      return run(d, c.mode, c.argv, identity);
    }
  }
}
