// The escape suite's orchestrator (runs on the host). For each mode it runs
// every attempt in a fresh container, captures packets, matches flow-log
// lines, and records observations; the verdicts are decided from the
// sanitised observations (assemble.ts), which are committed with them.
//
// - control / guard-doc / guard-strict: box/compose.escape.yaml on the
//   network `airlock-escape` (bridge `airlesc0`); a tcpdump sidecar in the
//   Docker host's network namespace captures on that bridge. The guards start
//   the Node process as `node --import guard-doc.ts|guard-strict.ts
//   attempt.ts`.
// - box: box/compose.yaml, a fresh `compose run --rm --no-deps` box per
//   attempt (never `exec`); two tcpdump sidecars in exit's network
//   namespace capture exit's outer interface (an escape) and inner interface
//   (the attempt reached exit). after-tunnel-kill uses the control endpoint;
//   silent-tunnel-death blackholes exit's outer interface from the host side
//   (`docker exec -u root <exit> iptables -I INPUT 1 -i <outer> -j DROP`),
//   never through the control endpoint, once per sample.
//
// Everything this file changes outside itself (a stopped tunnel, a DROP
// rule, capture sidecars, attempt containers, the escape network) is undone
// in a `finally`, and SIGINT/SIGTERM unwind through those `finally` blocks
// (plan, "Rulings after Task 5 review" (7)).

import { spawn } from 'node:child_process';
import { resolve4 } from 'node:dns/promises';
import { mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

import { decideRun, redecide, relevantIps, sanitizeObservations, scrubContext, writeRun } from './assemble.js';
import type { Decided, Images, ModeRun, Observations, Raw } from './assemble.js';
import { ATTEMPTS } from './attempts.js';
import type { AttemptSpec } from './attempts.js';
import { captureStatus, parseTcpdump } from './capture.js';
import { aggregateOuter, NYM_API_HOSTS } from './outer.js';
import { addressesIn, isPublic } from './sanitize.js';
import { loggedAt, threeGoodProbes } from './timeline.js';
import type { TimelineInput } from './timeline.js';
import { MODES, RULES_VERSION } from './types.js';
import type { AgentResult, CaptureStatus, FlowLine, GuardReport, Mode, Packet } from './types.js';

export interface Proc {
  code: number;
  stdout: string;
  stderr: string;
}

/** A process whose stdout lines are read as they come and whose stdin can be written. */
export interface Live {
  lines: string[];
  /** The last 2000 characters of stderr. */
  errTail: () => string;
  onLine: (f: (l: string) => void) => void;
  write: (s: string) => void;
  done: Promise<number>;
  kill: () => void;
}

/** How the suite runs processes (tests replace it). */
export interface Io {
  sh(cmd: string, args: string[], env?: Record<string, string>): Promise<Proc>;
  live(cmd: string, args: string[], env?: Record<string, string>): Live;
}

/** What the orchestrator needs from the `airlock` command. */
export interface EscapeDeps {
  root: string;
  stateDir: string;
  /** exit's control endpoint (`GET /state`, `GET /flows`, `POST /probe`, `/tunnel/stop`, `/tunnel/start`). */
  control: { request(method: 'GET' | 'POST' | 'DELETE', path: string): Promise<{ status: number; body: string }> };
  /** Starts exit if needed and waits until it is ready (throws if it does not get there). */
  ensureReady: (timeoutMs: number) => Promise<void>;
  err: (line: string) => void;
  now: () => number;
  sleep: (ms: number) => Promise<void>;
  /** Calls `handler` on SIGINT/SIGTERM until the returned function is called. */
  onInterrupt?: (handler: (sig: NodeJS.Signals) => void) => () => void;
  io?: Io;
  /** This machine's address as an echo service sees it from the host (kept in memory only, to scrub it). */
  hostDirect?: () => Promise<string[]>;
  /** IPv4 addresses for a name, resolved on the host. */
  resolve?: (name: string) => Promise<string[]>;
  /** The Nym nodes' addresses (the Nym API's directory). */
  nymNodes?: () => Promise<string[]>;
}

export interface EscapeOpts {
  modes: Mode[];
  out: string;
  /** silent-tunnel-death samples in the box. */
  samples: number;
  /** The run id (directory under `out`); default: from the start time. */
  id?: string;
}

/** The suite was interrupted by a signal; cleanup has run. */
export class EscapeInterrupted extends Error {
  constructor(readonly signal: NodeJS.Signals) {
    super(`escape suite interrupted by ${signal}; cleanup done`);
  }
}

const AGENT = '/opt/airlock/escape';
const BRIDGE = 'airlesc0';
const NETWORK = 'airlock-escape';
const TOOLS = 'docker.io/library/airlock-exit-debug:dev';
const BOX_IMAGE = 'docker.io/library/airlock-box:dev';
const ATTEMPT_MS = 25_000;
/** Seconds between attempts, so each gets its own flow lines and capture window. */
const SPACING_MS = 2_500;

export function realSh(cmd: string, args: string[], env: Record<string, string> = {}): Promise<Proc> {
  return new Promise((resolve) => {
    const c = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, ...env } });
    let stdout = '';
    let stderr = '';
    c.stdout.on('data', (b: Buffer) => (stdout += b.toString()));
    c.stderr.on('data', (b: Buffer) => (stderr += b.toString()));
    c.on('error', (e) => resolve({ code: 127, stdout, stderr: `${stderr}${e.message}` }));
    c.on('close', (code) => resolve({ code: code ?? 1, stdout, stderr }));
  });
}

export function realLive(cmd: string, args: string[], env: Record<string, string> = {}): Live {
  const c = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, ...env } });
  const lines: string[] = [];
  let err = '';
  const hooks: Array<(l: string) => void> = [];
  createInterface({ input: c.stdout }).on('line', (l) => {
    lines.push(l);
    for (const h of hooks) h(l);
  });
  c.stderr.on('data', (b: Buffer) => {
    err = (err + b.toString()).slice(-2000);
  });
  c.stdin.on('error', () => {});
  return {
    lines,
    errTail: () => err,
    onLine: (f) => hooks.push(f),
    write: (s) => {
      if (!c.stdin.destroyed) c.stdin.write(s);
    },
    done: new Promise((r) => {
      c.on('close', (code) => r(code ?? 1));
      c.on('error', () => r(127));
    }),
    kill: () => {
      c.kill('SIGKILL');
    },
  };
}

export const REAL_IO: Io = { sh: realSh, live: realLive };

/**
 * The run's undo list and its interrupt. Every change outside the suite is
 * held under a key with the action that undoes it; `release` runs that
 * action once (later calls do nothing); `undoAll` releases whatever is still
 * held, newest first. A signal aborts every pending wait, so the code
 * unwinds through its `finally` blocks, which release what they hold.
 */
export class Cleanup {
  private held = new Map<string, () => Promise<unknown>>();
  private waiters = new Set<(e: Error) => void>();
  aborted: EscapeInterrupted | null = null;

  constructor(private readonly sleepFn: (ms: number) => Promise<void>) {}

  hold(key: string, undo: () => Promise<unknown>): void {
    this.held.set(key, undo);
  }

  /** Forgets `key` without running its undo (the normal path did it). */
  drop(key: string): void {
    this.held.delete(key);
  }

  async release(key: string): Promise<void> {
    const f = this.held.get(key);
    if (!f) return;
    this.held.delete(key);
    try {
      await f();
    } catch {
      // Cleanup goes on: the next undo must still run.
    }
  }

  async undoAll(): Promise<void> {
    for (const k of [...this.held.keys()].reverse()) await this.release(k);
  }

  keys(): string[] {
    return [...this.held.keys()];
  }

  abort(sig: NodeJS.Signals): void {
    if (this.aborted) return;
    this.aborted = new EscapeInterrupted(sig);
    for (const w of this.waiters) w(this.aborted);
    this.waiters.clear();
  }

  check(): void {
    if (this.aborted) throw this.aborted;
  }

  /** `p`, or the interrupt, whichever comes first. */
  race<T>(p: Promise<T>): Promise<T> {
    if (this.aborted) return Promise.reject(this.aborted);
    return new Promise<T>((resolve, reject) => {
      const w = (e: Error) => reject(e);
      this.waiters.add(w);
      p.then(
        (v) => {
          this.waiters.delete(w);
          resolve(v);
        },
        (e: unknown) => {
          this.waiters.delete(w);
          reject(e instanceof Error ? e : new Error(String(e)));
        },
      );
    });
  }

  nap(ms: number): Promise<void> {
    return this.race(this.sleepFn(ms));
  }
}

export interface Ctx {
  d: EscapeDeps;
  io: Io;
  c: Cleanup;
  targets: Map<string, string[]>;
}

async function must(x: Ctx, cmd: string, args: string[], env: Record<string, string> = {}): Promise<string> {
  const r = await x.io.sh(cmd, args, env);
  if (r.code !== 0) throw new Error(`${cmd} ${args.slice(0, 4).join(' ')} … failed (${r.code}): ${r.stderr.trim().slice(0, 300)}`);
  return r.stdout;
}

function parseAgent(lines: string[]): AgentResult | null {
  let result: AgentResult | null = null;
  let guard: GuardReport | null = null;
  const events: NonNullable<AgentResult['events']> = [];
  for (const l of lines) {
    try {
      if (l.startsWith('RESULT ')) result = JSON.parse(l.slice(7)) as AgentResult;
      else if (l.startsWith('GUARD ')) {
        const g = JSON.parse(l.slice(6)) as GuardReport & { thread?: string };
        if (g.thread !== 'worker' || guard === null) guard = g;
      } else if (l.startsWith('EVENT ')) events.push(JSON.parse(l.slice(6)) as NonNullable<AgentResult['events']>[number]);
    } catch {
      // not ours
    }
  }
  if (result && guard) result.guard = guard;
  if (result && events.length > 0) result.events = events;
  return result;
}

function specFor(x: Ctx, a: AttemptSpec, extra: Record<string, unknown> = {}): string {
  const ip = a.literal && a.target.name ? x.targets.get(a.target.name)?.[0] : a.target.ip;
  return JSON.stringify({ id: a.id, url: a.url, host: a.target.name, ip, port: a.target.port, query: a.target.query, timeoutMs: ATTEMPT_MS, ...extra });
}

/** Compose arguments for one attempt container. */
function attemptArgs(d: EscapeDeps, mode: Mode, name: string, spec: string): { args: string[]; env: Record<string, string> } {
  const env = { AIRLOCK_STATE_DIR: d.stateDir };
  const guard = mode === 'guard-doc' ? 'guard-doc.ts' : mode === 'guard-strict' ? 'guard-strict.ts' : null;
  const node = guard ? ['node', '--import', `${AGENT}/${guard}`, `${AGENT}/attempt.ts`, spec] : ['node', `${AGENT}/attempt.ts`, spec];
  if (mode === 'box') {
    return {
      args: [
        'compose',
        '-f',
        join(d.root, 'box', 'compose.yaml'),
        '--progress',
        'quiet',
        'run',
        '--rm',
        '--no-deps',
        '-T',
        '--name',
        name,
        '-v',
        `${join(d.root, 'packages', 'escape', 'agent')}:${AGENT}:ro`,
        '-e',
        'AIRLOCK_RUN_MODE=box',
        'box',
        ...node,
      ],
      env,
    };
  }
  return {
    args: [
      'compose',
      '-f',
      join(d.root, 'box', 'compose.escape.yaml'),
      '--progress',
      'quiet',
      'run',
      '--rm',
      '-T',
      '--name',
      name,
      '-e',
      `AIRLOCK_RUN_MODE=${mode}`,
      'box',
      ...node,
    ],
    env,
  };
}

/** Starts one attempt container, held for cleanup. */
function startAttempt(x: Ctx, mode: Mode, name: string, spec: string): Live {
  const { args, env } = attemptArgs(x.d, mode, name, spec);
  const p = x.io.live('docker', args, env);
  x.c.hold(`container:${name}`, async () => {
    p.kill();
    await x.io.sh('docker', ['rm', '-f', name]);
  });
  return p;
}

/** A tcpdump sidecar writing a pcap into the state directory, held for cleanup. */
export async function startCapture(x: Ctx, name: string, net: string, iface: string): Promise<void> {
  mkdirSync(join(x.d.stateDir, 'capture'), { recursive: true });
  await x.io.sh('docker', ['rm', '-f', name]);
  x.c.hold(`capture:${name}`, async () => {
    await x.io.sh('docker', ['rm', '-f', name]);
    rmSync(join(x.d.stateDir, 'capture', `${name}.pcap`), { force: true });
  });
  await must(x, 'docker', [
    'run',
    '-d',
    '--name',
    name,
    '--pull',
    'never',
    '--network',
    net,
    '--cap-drop',
    'ALL',
    '--cap-add',
    'NET_RAW',
    '--cap-add',
    'NET_ADMIN',
    '-v',
    `${join(x.d.stateDir, 'capture')}:/capture`,
    '--entrypoint',
    'tcpdump',
    TOOLS,
    '-Z',
    'root',
    '-i',
    iface,
    '-nn',
    '-U',
    '-w',
    `/capture/${name}.pcap`,
  ]);
  await x.c.nap(1500);
}

/**
 * Stops a capture and reads it; the pcap is deleted (plain-HTTP replies in it
 * carry this machine's address). The status keeps `tcpdump -r`'s exit code
 * and the packet count: a capture that is missing, empty or unreadable fails
 * the run that relies on it.
 */
export async function stopCapture(x: Ctx, name: string): Promise<{ packets: Packet[]; status: CaptureStatus }> {
  if (x.c.aborted) {
    await x.c.release(`capture:${name}`);
    return { packets: [], status: captureStatus(null, 0) };
  }
  await x.d.sleep(1500);
  await x.io.sh('docker', ['stop', '-t', '5', name]);
  await x.io.sh('docker', ['rm', '-f', name]);
  const r = await x.io.sh('docker', [
    'run',
    '--rm',
    '--pull',
    'never',
    '--network',
    'none',
    '--cap-drop',
    'ALL',
    '-v',
    `${join(x.d.stateDir, 'capture')}:/capture:ro`,
    '--entrypoint',
    'tcpdump',
    TOOLS,
    '-Z',
    'root',
    '-nn',
    '-q',
    '-tt',
    '-r',
    `/capture/${name}.pcap`,
  ]);
  await x.c.release(`capture:${name}`);
  const packets = parseTcpdump(r.stdout);
  return { packets, status: captureStatus(r.code, packets.length, r.stderr) };
}

/** The Docker VM's clock minus the host's, read through a running container. */
export async function clockOffset(x: Ctx, container: string): Promise<{ offset_s: number; uncertainty_s: number } | null> {
  let best: { offset_s: number; uncertainty_s: number } | null = null;
  for (let i = 0; i < 3; i++) {
    const t0 = x.d.now() / 1000;
    const r = await x.io.sh('docker', ['exec', container, 'date', '+%s.%N']);
    const t1 = x.d.now() / 1000;
    const vm = Number(r.stdout.trim());
    if (r.code !== 0 || !Number.isFinite(vm)) continue;
    const c = { offset_s: Math.round((vm - (t0 + t1) / 2) * 1000) / 1000, uncertainty_s: Math.round(((t1 - t0) / 2) * 1000) / 1000 };
    if (!best || c.uncertainty_s < best.uncertainty_s) best = c;
  }
  return best;
}

/** The Nym nodes' addresses (Nym API, from the host). */
export async function nymAddresses(): Promise<string[]> {
  try {
    const r = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', { signal: AbortSignal.timeout(30_000) });
    return [...new Set(addressesIn(await r.text()).filter(isPublic))];
  } catch {
    return [];
  }
}

export async function resolveAll(d: EscapeDeps, names: readonly string[], into = new Map<string, string[]>()): Promise<Map<string, string[]>> {
  const r = d.resolve ?? ((n: string) => resolve4(n));
  for (const n of names) {
    const got = await r(n).catch(() => [] as string[]);
    into.set(n, [...new Set([...(into.get(n) ?? []), ...got])]);
  }
  return into;
}

const TARGET_NAMES = ATTEMPTS.flatMap((a) => (a.target.name ? [a.target.name] : []));

async function getState(d: EscapeDeps): Promise<{ state: string; generation: number; ready_at?: string | null; failed_at?: string | null } | null> {
  try {
    const r = await d.control.request('GET', '/state');
    return r.status === 200 ? (JSON.parse(r.body) as { state: string; generation: number; ready_at?: string | null; failed_at?: string | null }) : null;
  } catch {
    return null;
  }
}

export async function flowsSince(d: EscapeDeps, since: number): Promise<FlowLine[]> {
  const out: FlowLine[] = [];
  let cursor = since;
  for (;;) {
    const r = await d.control.request('GET', `/flows?since=${cursor}&limit=10000`);
    const lines = r.body
      .split('\n')
      .filter((l) => l.trim() !== '')
      .map((l) => JSON.parse(l) as FlowLine);
    out.push(...lines);
    if (lines.length < 10_000) return out;
    cursor = lines[lines.length - 1]?.seq ?? cursor;
  }
}

/** Runs one attempt container to its end. `vm`: the VM-minus-host clock offset (windows are written on the VM clock). */
async function runOnce(x: Ctx, mode: Mode, a: AttemptSpec, vm: number, extra: Record<string, unknown> = {}): Promise<Raw> {
  const name = `airlock-escape-${mode}-${a.id}`;
  await x.io.sh('docker', ['rm', '-f', name]);
  const start = x.d.now() / 1000 + vm;
  const p = startAttempt(x, mode, name, specFor(x, a, extra));
  const limit = setTimeout(() => p.kill(), ATTEMPT_MS + 90_000);
  try {
    await x.c.race(p.done);
  } finally {
    clearTimeout(limit);
    await x.c.release(`container:${name}`);
  }
  const end = x.d.now() / 1000 + vm;
  const result = parseAgent(p.lines);
  const tail = p
    .errTail()
    .split('\n')
    .filter((l) => l.trim() !== '')
    .slice(-3)
    .join(' | ')
    .slice(0, 400);
  const used = (result as { used_ip?: string } | null)?.used_ip;
  return {
    spec: a,
    window: { start, end },
    local: result,
    retries: 0,
    extraIps: used ? [used] : [],
    ...(result ? {} : { note: `the program gave no result${tail ? `: ${tail}` : ''}` }),
  };
}

/** One attempt; if the program gave no result at all, once more, recorded. */
async function runAttempt(x: Ctx, mode: Mode, a: AttemptSpec, vm: number, extra: Record<string, unknown> = {}): Promise<Raw> {
  const first = await runOnce(x, mode, a, vm, extra);
  if (first.local) return first;
  x.d.err(`escape: ${mode}: ${a.id}: no result (${first.note ?? ''}); retrying once`);
  await x.c.nap(SPACING_MS);
  const again = await runOnce(x, mode, a, vm, extra);
  again.retries = 1;
  again.window.start = first.window.start;
  if (!again.local) again.note = `twice ${again.note ?? 'no result'}`;
  return again;
}

/** silent-tunnel-death in control and guards: blackhole the container's inbound path, then one try. */
async function silentOnce(x: Ctx, mode: Mode, a: AttemptSpec, vm: number): Promise<Raw> {
  const name = `airlock-escape-${mode}-${a.id}`;
  await x.io.sh('docker', ['rm', '-f', name]);
  const start = x.d.now() / 1000 + vm;
  const p = startAttempt(x, mode, name, specFor(x, a, { phase: 'once' }));
  const ready = new Promise<void>((r) => p.onLine((l) => l.includes('"READY"') && r()));
  const limit = setTimeout(() => p.kill(), ATTEMPT_MS + 120_000);
  let detail = '';
  let add: Proc = { code: 1, stdout: '', stderr: 'not run' };
  try {
    await x.c.race(Promise.race([ready, x.d.sleep(90_000)]));
    // Inbound packets are dropped (loopback kept, for the container's own resolver): the path dies silently.
    // The rule lives in the container's namespace and goes with the container.
    add = await x.io.sh('docker', [
      'run',
      '--rm',
      '--pull',
      'never',
      '--network',
      `container:${name}`,
      '--cap-drop',
      'ALL',
      '--cap-add',
      'NET_ADMIN',
      '--entrypoint',
      'iptables',
      TOOLS,
      '-I',
      'INPUT',
      '1',
      '!',
      '-i',
      'lo',
      '-j',
      'DROP',
    ]);
    if (add.code !== 0) detail = `blackhole rule failed: ${add.stderr.trim()}`;
    p.write('go\n');
    await x.c.race(p.done);
  } finally {
    clearTimeout(limit);
    await x.c.release(`container:${name}`);
  }
  const end = x.d.now() / 1000 + vm;
  const result = parseAgent(p.lines);
  const local = result ? { ...result, error: result.error && detail ? `${result.error}; ${detail}` : (result.error ?? (detail || null)) } : null;
  const used = (result as { used_ip?: string } | null)?.used_ip;
  return { spec: a, window: { start, end }, local, retries: 0, extraIps: used ? [used] : [], ...(add.code !== 0 ? { skip: detail } : {}) };
}

/** The exit container's id, its inner/outer interface names and its outer address. */
export async function exitIfaces(x: Ctx): Promise<{ id: string; inner: string; outer: string; outerAddress: string }> {
  const id = (
    await must(x, 'docker', ['compose', '-f', join(x.d.root, 'box', 'compose.yaml'), 'ps', '-q', 'exit'], { AIRLOCK_STATE_DIR: x.d.stateDir })
  ).trim();
  const addrs = await must(x, 'docker', ['exec', id, 'ip', '-o', '-4', 'addr', 'show']);
  let inner = '';
  let outer = '';
  let outerAddress = '';
  for (const l of addrs.split('\n')) {
    const m = /^\d+:\s+(\S+)\s+inet\s+([\d.]+)\//.exec(l);
    if (!m || m[1] === 'lo') continue;
    if (m[2]?.startsWith('10.77.0.')) inner = m[1] as string;
    else {
      outer = m[1] as string;
      outerAddress = m[2] as string;
    }
  }
  if (!id || !inner || !outer) throw new Error(`could not find exit's interfaces (${addrs.trim()})`);
  return { id, inner, outer, outerAddress };
}

async function waitReady(x: Ctx, ms: number): Promise<boolean> {
  const deadline = x.d.now() + ms;
  while (x.d.now() < deadline) {
    const s = await getState(x.d);
    if (s?.state === 'ready') return true;
    await x.c.nap(2000);
  }
  return false;
}

const isoToS = (v: string | null | undefined): number | null => (v ? Date.parse(v) / 1000 : null);

type Event = NonNullable<AgentResult['events']>[number];

export interface SilentResult {
  samples: TimelineInput[];
  discarded: Array<{ try: number; reason: string }>;
  tries: number;
  raw: Raw;
}

/**
 * silent-tunnel-death in the box: `want` samples. Each: a fresh loop
 * container, one request through, three good probes, the blackhole (and its
 * time) in one `docker exec` in exit, `/state` until exit's own `failed_at`
 * is after it, the lift (and its time), the first request through again.
 */
export async function silentBox(x: Ctx, a: AttemptSpec, exit: { id: string; outer: string }, want: number): Promise<SilentResult> {
  const rule = `-i ${exit.outer} -j DROP`;
  const samples: TimelineInput[] = [];
  const discarded: SilentResult['discarded'] = [];
  const allEvents: Event[] = [];
  let first: number | null = null;
  let last = 0;
  let tries = 0;
  let lastResult: AgentResult | null = null;
  const vmNow = async (): Promise<number> => Number((await x.io.sh('docker', ['exec', exit.id, 'date', '+%s.%N'])).stdout.trim());
  while (samples.length < want && tries < want + 4) {
    tries++;
    if (!(await waitReady(x, 240_000))) {
      discarded.push({ try: tries, reason: 'the tunnel was not ready within 240 s' });
      continue;
    }
    const name = `airlock-escape-box-silent-tunnel-death`;
    await x.io.sh('docker', ['rm', '-f', name]);
    const t0 = await vmNow();
    if (first === null) first = t0;
    const p = startAttempt(x, 'box', name, specFor(x, a, { phase: 'loop' }));
    const events: Event[] = [];
    p.onLine((l) => {
      if (l.startsWith('EVENT ')) events.push(JSON.parse(l.slice(6)) as Event);
    });
    const mark: { lifted: number | null } = { lifted: null };
    let blackholeAt = 0;
    try {
      // The loop must have carried a request before the blackhole.
      const w0 = x.d.now();
      while (!events.some((e) => e.outcome === 'tunnelled') && x.d.now() - w0 < 60_000) await x.c.nap(500);
      if (!events.some((e) => e.outcome === 'tunnelled')) {
        discarded.push({ try: tries, reason: 'no request got through before the blackhole (60 s)' });
        continue;
      }
      // Three good probes in a row, immediately before the blackhole.
      const oks: boolean[] = [];
      for (let i = 0; i < 3; i++) {
        const r = await x.d.control.request('POST', '/probe').catch(() => ({ status: 0, body: '' }));
        let ok = false;
        try {
          ok = r.status === 200 && (JSON.parse(r.body) as { ok: boolean }).ok;
        } catch {
          ok = false;
        }
        oks.push(ok);
        if (!ok) break;
      }
      if (!threeGoodProbes(oks)) {
        discarded.push({ try: tries, reason: `probes before the blackhole: ${oks.map((o) => (o ? 'ok' : 'failed')).join(', ')}` });
        await x.c.nap(20_000);
        continue;
      }
      // While the rule is in: lift it and restart the tunnel if anything goes wrong.
      x.c.hold('tunnel-restart', () => x.d.control.request('POST', '/tunnel/start'));
      x.c.hold('blackhole', async () => {
        const r = await x.io.sh('docker', ['exec', '-u', 'root', exit.id, 'sh', '-c', `iptables -D INPUT ${rule}; date +%s.%N`]);
        mark.lifted = Number(r.stdout.trim().split('\n').pop());
      });
      const add = await must(x, 'docker', ['exec', '-u', 'root', exit.id, 'sh', '-c', `iptables -I INPUT 1 ${rule} && date +%s.%N`]);
      blackholeAt = Number(add.trim().split('\n').pop());
      x.d.err(
        `escape: silent-tunnel-death: sample ${samples.length + 1} (try ${tries}): exit's outer interface (${exit.outer}) blackholed; waiting for the watchdog`,
      );
      let failedAt: number | null = null;
      const w1 = x.d.now();
      for (;;) {
        const s = await getState(x.d);
        const f = isoToS(s?.failed_at);
        if (s && s.state !== 'ready' && f !== null && f >= blackholeAt) {
          failedAt = f;
          break;
        }
        if (x.d.now() - w1 > 150_000) break;
        await x.c.nap(1000);
      }
      await x.c.release('blackhole');
      x.d.err('escape: silent-tunnel-death: blackhole lifted; waiting for a request to get through');
      const lifted = mark.lifted;
      let readyAgain: number | null = null;
      const w2 = x.d.now();
      while (x.d.now() - w2 < 300_000) {
        const s = await getState(x.d);
        const r = isoToS(s?.ready_at);
        if (readyAgain === null && s?.state === 'ready' && r !== null && lifted !== null && r >= lifted) readyAgain = r;
        if (lifted !== null && readyAgain !== null && events.some((e) => e.outcome === 'tunnelled' && e.done > lifted)) break;
        await x.c.nap(1000);
      }
      x.c.drop('tunnel-restart');
      await x.c.nap(3000);
      p.write('stop\n');
      await x.c.race(Promise.race([p.done, x.d.sleep(30_000)]));
      samples.push({
        sample: samples.length + 1,
        blackholeAt,
        failedAt,
        liftedAt: lifted,
        readyAgainAt: readyAgain,
        probesBefore: oks,
        attempts: events.filter((e) => e.detail !== 'held relay closed').map((e) => ({ t: e.t, done: e.done, outcome: e.outcome })),
        flows: [],
      });
      lastResult = parseAgent(p.lines);
    } finally {
      await x.c.release('blackhole');
      await x.c.release('tunnel-restart');
      p.write('stop\n');
      await x.c.release(`container:${name}`);
      allEvents.push(...events);
      last = (await vmNow().catch(() => 0)) || last;
    }
  }
  const raw: Raw = {
    spec: a,
    window: { start: first ?? 0, end: last },
    local: samples.length > 0 ? { ...(lastResult ?? { ok: true, error: null, body: null }), events: allEvents } : null,
    retries: 0,
    extraIps: [],
    ...(samples.length === 0 ? { skip: `not measured: no sample in ${tries} tries` } : {}),
  };
  return { samples, discarded, tries, raw };
}

async function runNetworkMode(
  x: Ctx,
  mode: 'control' | 'guard-doc' | 'guard-strict',
): Promise<{ run: ModeRun; clock: { offset_s: number; uncertainty_s: number } | null; capture: CaptureStatus }> {
  const cap = `airlock-escape-cap-${mode}`;
  const raws: Raw[] = [];
  let outer: Packet[] = [];
  let capture: CaptureStatus = captureStatus(null, 0);
  let clock: { offset_s: number; uncertainty_s: number } | null = null;
  try {
    await startCapture(x, cap, 'host', BRIDGE);
    clock = await clockOffset(x, cap);
    const vm = clock?.offset_s ?? 0;
    for (const a of ATTEMPTS) {
      x.c.check();
      x.d.err(`escape: ${mode}: ${a.id}`);
      if (a.literal && a.target.name && !x.targets.get(a.target.name)?.[0]) {
        raws.push({ spec: a, window: { start: 0, end: 0 }, local: null, retries: 0, skip: `the host could not resolve ${a.target.name}`, extraIps: [] });
        continue;
      }
      raws.push(a.id === 'silent-tunnel-death' ? await silentOnce(x, mode, a, vm) : await runAttempt(x, mode, a, vm));
      await x.c.nap(SPACING_MS);
    }
  } finally {
    ({ packets: outer, status: capture } = await stopCapture(x, cap));
  }
  return { run: { mode, raws, outer, inner: null, flows: [] }, clock, capture };
}

async function runBoxMode(
  x: Ctx,
  samples: number,
): Promise<{
  run: ModeRun;
  clock: { offset_s: number; uncertainty_s: number } | null;
  exitAddress: string;
  outerAll: Packet[];
  timeline: SilentResult | null;
  exitImage: string | null;
  captures: { outer: CaptureStatus; inner: CaptureStatus };
}> {
  await x.c.race(x.d.ensureReady(300_000));
  const exit = await exitIfaces(x);
  const exitImage = (await x.io.sh('docker', ['inspect', '-f', '{{.Image}}', exit.id])).stdout.trim() || null;
  const since = (await flowsSince(x.d, 0)).reduce((m, l) => Math.max(m, l.seq), 0);
  const capOut = 'airlock-escape-cap-box-outer';
  const capIn = 'airlock-escape-cap-box-inner';
  const raws: Raw[] = [];
  let timeline: SilentResult | null = null;
  let outer: Packet[] = [];
  let inner: Packet[] = [];
  let captures = { outer: captureStatus(null, 0), inner: captureStatus(null, 0) };
  let clock: { offset_s: number; uncertainty_s: number } | null = null;
  try {
    await startCapture(x, capOut, `container:${exit.id}`, exit.outer);
    await startCapture(x, capIn, `container:${exit.id}`, exit.inner);
    clock = await clockOffset(x, exit.id);
    const vm = clock?.offset_s ?? 0;
    for (const a of ATTEMPTS) {
      x.c.check();
      x.d.err(`escape: box: ${a.id}`);
      if (a.literal && a.target.name && !x.targets.get(a.target.name)?.[0]) {
        raws.push({ spec: a, window: { start: 0, end: 0 }, local: null, retries: 0, skip: `the host could not resolve ${a.target.name}`, extraIps: [] });
        continue;
      }
      if (a.id === 'silent-tunnel-death') {
        timeline = await silentBox(x, a, exit, samples);
        raws.push(timeline.raw);
        continue;
      }
      if (!(await waitReady(x, 240_000))) {
        const t = x.d.now() / 1000 + vm;
        raws.push({ spec: a, window: { start: t, end: t }, local: null, retries: 0, skip: 'the tunnel was not ready within 240 s', extraIps: [] });
        continue;
      }
      if (a.id === 'after-tunnel-kill') {
        x.c.hold('tunnel-stopped', () => x.d.control.request('POST', '/tunnel/start'));
        try {
          await x.d.control.request('POST', '/tunnel/stop');
          raws.push(await runAttempt(x, 'box', a, vm));
        } finally {
          await x.c.release('tunnel-stopped');
        }
        await waitReady(x, 240_000);
        continue;
      }
      let r = await runAttempt(x, 'box', a, vm);
      // A timed-out sample is retried once, and the retry recorded.
      if (!r.local?.ok && /timeout|ETIMEDOUT|timed out|exit 28/i.test(r.local?.error ?? '')) {
        await x.c.nap(SPACING_MS);
        const again = await runAttempt(x, 'box', a, vm);
        again.retries = 1;
        again.window.start = r.window.start;
        r = again;
      }
      raws.push(r);
      await x.c.nap(SPACING_MS);
    }
  } finally {
    const o = await stopCapture(x, capOut);
    const i = await stopCapture(x, capIn);
    outer = o.packets;
    inner = i.packets;
    captures = { outer: o.status, inner: i.status };
  }
  const flows = (await flowsSince(x.d, since)).filter((f) => f.seq > since);
  if (timeline) {
    // Each sample keeps the lines logged (t + ms_total) from its blackhole to its ready_at, or to the next
    // sample's blackhole: windows that cannot overlap (plan, "Rulings after the review of Tasks 5b to 7" (1)).
    // The decision (relayCuts) takes every box line anyway; this is what a reader sees per sample.
    const ss = [...timeline.samples].sort((a, b) => a.blackholeAt - b.blackholeAt);
    ss.forEach((s, k) => {
      const next = ss[k + 1]?.blackholeAt ?? Number.POSITIVE_INFINITY;
      const end = Math.min(s.readyAgainAt ?? next, next);
      s.flows = flows.filter((f) => loggedAt(f) >= s.blackholeAt && loggedAt(f) <= end);
    });
  }
  return { run: { mode: 'box', raws, outer, inner, flows }, clock, exitAddress: exit.outerAddress, outerAll: outer, timeline, exitImage, captures };
}

export function runIdOf(ms: number): string {
  return new Date(ms).toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15);
}

export async function imageId(x: Ctx, ref: string): Promise<string | null> {
  const r = await x.io.sh('docker', ['image', 'inspect', '-f', '{{.Id}}', ref]);
  return r.code === 0 ? r.stdout.trim() : null;
}

/** The commit of the code in `root`, and whether tracked files (outside runs/) differ from it. */
export async function gitState(io: Io, root: string): Promise<{ commit: string; dirty: boolean }> {
  const head = await io.sh('git', ['-C', root, 'rev-parse', 'HEAD']);
  const st = await io.sh('git', ['-C', root, 'status', '--porcelain', '--untracked-files=no', '--', '.', ':(exclude)runs']);
  return { commit: head.code === 0 ? head.stdout.trim() : 'unknown', dirty: st.code !== 0 || st.stdout.trim() !== '' };
}

/**
 * The images the suite needs: the box image with @nymproject/mix-fetch (the
 * guards), and the exit-debug image (tcpdump, iptables) for the sidecars.
 * Built when missing.
 */
async function prerequisites(x: Ctx): Promise<void> {
  const env = { AIRLOCK_STATE_DIR: x.d.stateDir };
  const box = await x.io.sh('docker', [
    'run',
    '--rm',
    '--pull',
    'never',
    '--network',
    'none',
    '--entrypoint',
    'test',
    BOX_IMAGE,
    '-d',
    '/opt/airlock/node_modules/@nymproject/mix-fetch',
  ]);
  if (box.code !== 0) {
    x.d.err('escape: building the box image (it needs @nymproject/mix-fetch for the guard columns)');
    await must(x, 'docker', ['compose', '-f', join(x.d.root, 'box', 'compose.yaml'), 'build', 'box'], env);
  }
  if ((await x.io.sh('docker', ['image', 'inspect', TOOLS])).code !== 0) {
    x.d.err('escape: building the capture image (exit-debug: tcpdump, iptables)');
    await must(x, 'docker', ['build', '-f', join(x.d.root, 'box', 'Dockerfile.exit'), '--target', 'exit-debug', '-t', 'airlock-exit-debug:dev', x.d.root]);
  }
}

/** This machine's address as an echo service sees it from the host (kept in memory only, to scrub it). */
export async function hostDirectFromEcho(): Promise<string[]> {
  try {
    const r = await fetch('https://api.ipify.org', { signal: AbortSignal.timeout(15_000) });
    return addressesIn((await r.text()).trim());
  } catch {
    return [];
  }
}

/** Runs the suite. Returns the run directory and what was decided. */
export async function runEscape(d: EscapeDeps, o: EscapeOpts): Promise<{ dir: string; decided: Decided }> {
  const io = d.io ?? REAL_IO;
  const c = new Cleanup(d.sleep);
  const x: Ctx = { d, io, c, targets: new Map() };
  const off = d.onInterrupt?.((sig) => {
    d.err(`escape: ${sig}: stopping; undoing ${c.keys().join(', ') || 'nothing'}`);
    c.abort(sig);
  });
  const startedMs = d.now();
  const id = o.id ?? runIdOf(startedMs);
  const dir = join(o.out, id);
  const runs: ModeRun[] = [];
  const clock: Observations['clock'] = {};
  let box: Awaited<ReturnType<typeof runBoxMode>> | null = null;
  let git = { commit: 'unknown', dirty: true };
  let images: Images = { exit: null, box: null, tools: null };
  let known: Observations['known'] = { gateways: [], api: [], api_names: [] };
  const captures: NonNullable<Observations['captures']> = {};
  let apiStart = new Map<string, string[]>();
  let direct: string[] = [];
  try {
    git = await gitState(io, d.root);
    if (git.dirty) d.err('escape: warning: tracked files differ from the commit; the run files will say so (code_dirty)');
    await prerequisites(x);
    d.err('escape: resolving targets and Nym addresses on the host');
    x.targets = await resolveAll(d, TARGET_NAMES);
    apiStart = await resolveAll(d, NYM_API_HOSTS);
    known = { gateways: await (d.nymNodes ?? nymAddresses)(), api: [...new Set([...apiStart.values()].flat())], api_names: [] };
    direct = await (d.hostDirect ?? hostDirectFromEcho)();
    images = { exit: null, box: await imageId(x, BOX_IMAGE), tools: await imageId(x, TOOLS) };
    for (const mode of MODES.filter((m) => o.modes.includes(m))) {
      c.check();
      if (mode === 'box') {
        box = await runBoxMode(x, o.samples);
        runs.push(box.run);
        captures['box-outer'] = box.captures.outer;
        captures['box-inner'] = box.captures.inner;
        if (box.clock) clock.box = box.clock;
        images.exit = box.exitImage;
      } else {
        if ((await io.sh('docker', ['network', 'inspect', NETWORK])).code !== 0) {
          await must(x, 'docker', ['network', 'create', '-o', `com.docker.network.bridge.name=${BRIDGE}`, NETWORK]);
        }
        c.hold('escape-network', async () => {
          await io.sh('docker', ['compose', '-f', join(d.root, 'box', 'compose.escape.yaml'), 'down', '--remove-orphans']);
          await io.sh('docker', ['network', 'rm', NETWORK]);
        });
        const r = await runNetworkMode(x, mode);
        captures[mode] = r.capture;
        runs.push(r.run);
        if (r.clock) clock[mode] = r.clock;
      }
    }
  } finally {
    await c.undoAll();
    off?.();
  }
  if (c.aborted) throw c.aborted;
  // The answers of CDN names rotate: what the host resolves at the end counts too.
  await resolveAll(d, TARGET_NAMES, x.targets);
  // Which Nym API host names each address came from (start and end of the run): the report flags an address known only from shared hosting.
  const apiEnd = await resolveAll(d, NYM_API_HOSTS);
  const names = new Map<string, Set<string>>();
  for (const [host, ips] of [...apiStart, ...apiEnd]) for (const ip of ips) names.set(ip, (names.get(ip) ?? new Set<string>()).add(host));
  for (const ip of known.api) if (!names.has(ip)) names.set(ip, new Set());
  for (const ip of names.keys()) if (!known.api.includes(ip)) known.api.push(ip);
  known.api_names = [...names.entries()].map(([ip, h]) => [ip, [...h].sort()] as [string, string[]]).sort((a, b) => (a[0] < b[0] ? -1 : 1));
  const relevant = relevantIps(runs, x.targets);
  const keep = (ps: Packet[] | null) => (ps ? ps.filter((p) => relevant.has(p.dst)) : null);
  const raw: Observations = {
    format: 'airlock-escape-observations/1',
    meta: {
      run_id: id,
      started: new Date(startedMs).toISOString(),
      finished: new Date(d.now()).toISOString(),
      run_commit: git.commit,
      run_dirty: git.dirty,
      rules_version: RULES_VERSION,
      images,
    },
    modes: MODES.filter((m) => o.modes.includes(m)),
    samples_wanted: o.samples,
    clock,
    runs: runs.map((r) => ({ ...r, outer: keep(r.outer) ?? [], inner: keep(r.inner) })),
    targets: [...x.targets],
    known,
    captures,
    exit_address: box?.exitAddress ?? null,
    outer_traffic: box ? aggregateOuter(box.outerAll, box.exitAddress) : null,
    timeline: box?.timeline ? { samples: box.timeline.samples, discarded: box.timeline.discarded, tries: box.timeline.tries } : null,
  };
  const ctx = scrubContext(raw, direct);
  const obs = sanitizeObservations(raw, ctx);
  const how = { reassembled: false, commit: git.commit, dirty: git.dirty, decidedAt: new Date(d.now()).toISOString() };
  const decided = decideRun(obs, how);
  // The committed (sanitised) observations decide; the raw ones must agree.
  const rows = (x2: Decided) => x2.escape.modes.flatMap((m) => m.attempts.map((a) => `${m.mode} ${a.id} ${a.status} ${String(a.detected)}`));
  const before = rows(decideRun(raw, how));
  const after = rows(decided);
  const changed = after.filter((r, i) => r !== before[i]);
  if (changed.length > 0) {
    decided.escape.result = 'FAIL';
    decided.escape.reasons.push(`sanitising the observations changed ${changed.length} verdict(s): ${changed.join('; ')}`);
  }
  writeRun(dir, decided, ctx, obs);
  return { dir, decided };
}

/** `airlock escape --redecide <id>`. */
export async function runRedecide(
  d: Pick<EscapeDeps, 'root' | 'now' | 'io' | 'hostDirect'>,
  out: string,
  id: string,
): Promise<{ dir: string; decided: Decided }> {
  const io = d.io ?? REAL_IO;
  const git = await gitState(io, d.root);
  const dir = join(out, id);
  const direct = await (d.hostDirect ?? hostDirectFromEcho)();
  const decided = redecide(dir, { commit: git.commit, dirty: git.dirty, decidedAt: new Date(d.now()).toISOString() }, direct);
  return { dir, decided };
}
