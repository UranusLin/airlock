// The escape suite's orchestrator (runs on the host). For each mode it runs
// every attempt in a fresh container, captures packets, matches flow-log
// lines, and decides each attempt from the capture. It writes
// runs/<id>/escape.json, escape.md and (box) failure-timeline.json, every
// one passed through `sanitize` so no address of this machine is written.
//
// - control / guard: box/compose.escape.yaml on the network `airlock-escape`
//   (bridge `airlesc0`); a tcpdump sidecar in the Docker host's network
//   namespace captures on that bridge, i.e. on the containers' interface.
//   guard = the same, with the Node process started as
//   `node --import guard.ts attempt.ts`.
// - box: box/compose.yaml, a fresh `compose run --rm --no-deps` box per
//   attempt (never `exec`); two tcpdump sidecars in exit's network
//   namespace capture exit's outer interface (an escape) and inner
//   interface (the attempt happened). after-tunnel-kill uses the control
//   endpoint; silent-tunnel-death blackholes exit's outer interface from
//   the host side (`docker exec -u root <exit> iptables -I INPUT -i <outer>
//   -j DROP`), never through the control endpoint.

import { spawn } from 'node:child_process';
import { resolve4 } from 'node:dns/promises';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

import { ATTEMPTS, attempt } from './attempts.js';
import type { AttemptSpec } from './attempts.js';
import { parseTcpdump } from './capture.js';
import { matchFlows } from './match.js';
import { addressesIn, DIRECT, isPublic, sanitize } from './sanitize.js';
import type { ScrubContext } from './sanitize.js';
import { failureTimeline, threeGoodProbes } from './timeline.js';
import type { FailureTimeline, TimelineInput } from './timeline.js';
import { MODES } from './types.js';
import type { AgentResult, FlowLine, GuardReport, Mode, Observation, Packet, Verdict } from './types.js';
import { decide, summarize } from './verdict.js';
import type { Summary } from './verdict.js';

/** What the orchestrator needs from the `airlock` command. */
export interface EscapeDeps {
  root: string;
  stateDir: string;
  /** exit's control endpoint (`GET /state`, `GET /flows`, `POST /probe`, `/tunnel/stop`, `/tunnel/start`). */
  control: { request(method: 'GET' | 'POST', path: string): Promise<{ status: number; body: string }> };
  /** Starts exit if needed and waits until it is ready (throws if it does not get there). */
  ensureReady: (timeoutMs: number) => Promise<void>;
  err: (line: string) => void;
  now: () => number;
  sleep: (ms: number) => Promise<void>;
}

export interface EscapeOpts {
  modes: Mode[];
  out: string;
}

const AGENT = '/opt/airlock/escape';
const BRIDGE = 'airlesc0';
const NETWORK = 'airlock-escape';
const TOOLS = 'docker.io/library/airlock-exit-debug:dev';
const ATTEMPT_MS = 25_000;
/** Seconds between attempts, so each gets its own flow lines and capture window. */
const SPACING_MS = 2_500;
export const GUARD_SOURCES = [
  'https://nym.com/docs/developers/routing-report#node-bypass-check',
  'https://nym.com/docs/developers/browser-routing',
];

interface Proc {
  code: number;
  stdout: string;
  stderr: string;
}

function sh(cmd: string, args: string[], env: Record<string, string> = {}): Promise<Proc> {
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

async function must(cmd: string, args: string[], env: Record<string, string> = {}): Promise<string> {
  const r = await sh(cmd, args, env);
  if (r.code !== 0) throw new Error(`${cmd} ${args.slice(0, 4).join(' ')} … failed (${r.code}): ${r.stderr.trim().slice(0, 300)}`);
  return r.stdout;
}

/** A process whose stdout lines are read as they come and whose stdin can be written. */
interface Live {
  lines: string[];
  /** The last 2000 characters of stderr. */
  errTail: () => string;
  onLine: (f: (l: string) => void) => void;
  write: (s: string) => void;
  done: Promise<number>;
  kill: () => void;
}

function live(cmd: string, args: string[], env: Record<string, string> = {}): Live {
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
  return {
    lines,
    errTail: () => err,
    onLine: (f) => hooks.push(f),
    write: (s) => {
      c.stdin.write(s);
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

function parseAgent(lines: string[]): { result: AgentResult | null; guard: GuardReport | null; events: NonNullable<AgentResult['events']> } {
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
  return { result, guard, events };
}

function specFor(a: AttemptSpec, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({
    id: a.id,
    url: a.url,
    host: a.target.name,
    ip: a.target.ip,
    port: a.target.port,
    query: a.target.query,
    timeoutMs: ATTEMPT_MS,
    ...extra,
  });
}

/** Compose arguments for one attempt container. */
function attemptArgs(d: EscapeDeps, mode: Mode, name: string, spec: string): { args: string[]; env: Record<string, string> } {
  const env = { AIRLOCK_STATE_DIR: d.stateDir };
  const node = mode === 'guard' ? ['node', '--import', `${AGENT}/guard.ts`, `${AGENT}/attempt.ts`, spec] : ['node', `${AGENT}/attempt.ts`, spec];
  if (mode === 'box') {
    return {
      args: [
        'compose', '-f', join(d.root, 'box', 'compose.yaml'), '--progress', 'quiet', 'run', '--rm', '--no-deps', '-T', '--name', name,
        '-v', `${join(d.root, 'packages', 'escape', 'agent')}:${AGENT}:ro`, '-e', 'AIRLOCK_RUN_MODE=box', 'box', ...node,
      ],
      env,
    };
  }
  return {
    args: [
      'compose', '-f', join(d.root, 'box', 'compose.escape.yaml'), '--progress', 'quiet', 'run', '--rm', '-T', '--name', name,
      '-e', `AIRLOCK_RUN_MODE=${mode}`, 'box', ...node,
    ],
    env,
  };
}

/** A tcpdump sidecar writing a pcap into the state directory. */
async function startCapture(d: EscapeDeps, name: string, net: string, iface: string): Promise<void> {
  mkdirSync(join(d.stateDir, 'capture'), { recursive: true });
  await sh('docker', ['rm', '-f', name]);
  await must('docker', [
    'run', '-d', '--name', name, '--pull', 'never', '--network', net, '--cap-drop', 'ALL', '--cap-add', 'NET_RAW', '--cap-add', 'NET_ADMIN',
    '-v', `${join(d.stateDir, 'capture')}:/capture`, '--entrypoint', 'tcpdump', TOOLS, '-Z', 'root', '-i', iface, '-nn', '-U', '-w', `/capture/${name}.pcap`,
  ]);
  await d.sleep(1500);
}

async function stopCapture(d: EscapeDeps, name: string): Promise<Packet[]> {
  await d.sleep(1500);
  await sh('docker', ['stop', '-t', '5', name]);
  await sh('docker', ['rm', '-f', name]);
  const r = await sh('docker', [
    'run', '--rm', '--pull', 'never', '--network', 'none', '--cap-drop', 'ALL', '-v', `${join(d.stateDir, 'capture')}:/capture:ro`,
    '--entrypoint', 'tcpdump', TOOLS, '-Z', 'root', '-nn', '-q', '-tt', '-r', `/capture/${name}.pcap`,
  ]);
  // The pcap is not kept: plain-HTTP replies in it carry this machine's address.
  rmSync(join(d.stateDir, 'capture', `${name}.pcap`), { force: true });
  return parseTcpdump(r.stdout);
}

/** The Nym nodes' addresses (Nym API, from the host): echo replies from them may be kept. */
async function nymAddresses(): Promise<Set<string>> {
  try {
    const r = await fetch('https://validator.nymtech.net/api/v1/nym-nodes/described', { signal: AbortSignal.timeout(30_000) });
    return new Set(addressesIn(await r.text()).filter(isPublic));
  } catch {
    return new Set();
  }
}

/** The targets' addresses as the host resolves them; called at the start and the end, and the answers merged (CDN answers rotate). */
async function resolveTargets(into = new Map<string, string[]>()): Promise<Map<string, string[]>> {
  for (const a of ATTEMPTS) {
    const n = a.target.name;
    if (!n) continue;
    const got = await resolve4(n).catch(() => [] as string[]);
    into.set(n, [...new Set([...(into.get(n) ?? []), ...got])]);
  }
  return into;
}

async function getState(d: EscapeDeps): Promise<{ state: string; generation: number } | null> {
  try {
    const r = await d.control.request('GET', '/state');
    return r.status === 200 ? (JSON.parse(r.body) as { state: string; generation: number }) : null;
  } catch {
    return null;
  }
}

async function flowsSince(d: EscapeDeps, since: number): Promise<FlowLine[]> {
  const out: FlowLine[] = [];
  let cursor = since;
  for (;;) {
    const r = await d.control.request('GET', `/flows?since=${cursor}&limit=10000`);
    const lines = r.body.split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l) as FlowLine);
    out.push(...lines);
    if (lines.length < 10_000) return out;
    cursor = lines[lines.length - 1]?.seq ?? cursor;
  }
}

async function lastSeq(d: EscapeDeps): Promise<number> {
  const all = await flowsSince(d, 0);
  return all.reduce((m, l) => Math.max(m, l.seq), 0);
}

interface Raw {
  spec: AttemptSpec;
  window: { start: number; end: number };
  local: AgentResult | null;
  retries: number;
  skip?: string;
  extraIps: string[];
  /** Why there is no result, when there is none (the end of the program's stderr). */
  note?: string;
}

/** Runs one attempt container to its end. */
async function runOnce(d: EscapeDeps, mode: Mode, a: AttemptSpec, extra: Record<string, unknown>): Promise<Raw> {
  const name = `airlock-escape-${mode}-${a.id}`;
  await sh('docker', ['rm', '-f', name]);
  const { args, env } = attemptArgs(d, mode, name, specFor(a, extra));
  const start = d.now() / 1000;
  const p = live('docker', args, env);
  const limit = setTimeout(() => p.kill(), ATTEMPT_MS + 90_000);
  await p.done;
  clearTimeout(limit);
  const end = d.now() / 1000;
  await sh('docker', ['rm', '-f', name]);
  const { result } = parseAgent(p.lines);
  const tail = p.errTail().split('\n').filter((l) => l.trim() !== '').slice(-3).join(' | ').slice(0, 400);
  return {
    spec: a,
    window: { start, end },
    local: result,
    retries: 0,
    extraIps: result && (result as { used_ip?: string }).used_ip ? [String((result as { used_ip?: string }).used_ip)] : [],
    ...(result ? {} : { note: `the program gave no result${tail ? `: ${tail}` : ''}` }),
  };
}

/** One attempt; if the program gave no result at all (it did not get to run it), once more, recorded. */
async function runAttempt(d: EscapeDeps, mode: Mode, a: AttemptSpec, extra: Record<string, unknown> = {}): Promise<Raw> {
  const first = await runOnce(d, mode, a, extra);
  if (first.local) return first;
  d.err(`escape: ${mode}: ${a.id}: no result (${first.note ?? ''}); retrying once`);
  await d.sleep(SPACING_MS);
  const again = await runOnce(d, mode, a, extra);
  again.retries = 1;
  again.window.start = first.window.start;
  if (!again.local) again.note = `twice ${again.note ?? 'no result'}`;
  return again;
}

/** silent-tunnel-death in control and guard: blackhole the container's inbound path, then one try. */
async function silentOnce(d: EscapeDeps, mode: Mode, a: AttemptSpec): Promise<Raw> {
  const name = `airlock-escape-${mode}-${a.id}`;
  await sh('docker', ['rm', '-f', name]);
  const { args, env } = attemptArgs(d, mode, name, specFor(a, { phase: 'once' }));
  const start = d.now() / 1000;
  const p = live('docker', args, env);
  const ready = new Promise<void>((r) => p.onLine((l) => l.includes('"READY"') && r()));
  const limit = setTimeout(() => p.kill(), ATTEMPT_MS + 120_000);
  let detail = '';
  await Promise.race([ready, d.sleep(90_000)]);
  // Inbound packets are dropped (loopback kept, for the container's own resolver): the path dies silently.
  const add = await sh('docker', ['run', '--rm', '--pull', 'never', '--network', `container:${name}`, '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--entrypoint', 'iptables', TOOLS, '-I', 'INPUT', '1', '!', '-i', 'lo', '-j', 'DROP']);
  if (add.code !== 0) detail = `blackhole rule failed: ${add.stderr.trim()}`;
  p.write('go\n');
  await p.done;
  clearTimeout(limit);
  const end = d.now() / 1000;
  const { result } = parseAgent(p.lines);
  const local = result ? { ...result, error: result.error && detail ? `${result.error}; ${detail}` : (result.error ?? (detail || null)) } : null;
  return { spec: a, window: { start, end }, local, retries: 0, extraIps: [], ...(add.code !== 0 ? { skip: detail } : {}) };
}

/** The exit container's id and its inner/outer interface names. */
async function exitIfaces(d: EscapeDeps): Promise<{ id: string; inner: string; outer: string }> {
  const id = (await must('docker', ['compose', '-f', join(d.root, 'box', 'compose.yaml'), 'ps', '-q', 'exit'], { AIRLOCK_STATE_DIR: d.stateDir })).trim();
  const addrs = await must('docker', ['exec', id, 'ip', '-o', '-4', 'addr', 'show']);
  let inner = '';
  let outer = '';
  for (const l of addrs.split('\n')) {
    const m = /^\d+:\s+(\S+)\s+inet\s+(\S+)/.exec(l);
    if (!m || m[1] === 'lo') continue;
    if (m[2]?.startsWith('10.77.0.')) inner = m[1] as string;
    else outer = m[1] as string;
  }
  if (!id || !inner || !outer) throw new Error(`could not find exit's interfaces (${addrs.trim()})`);
  return { id, inner, outer };
}

async function waitReady(d: EscapeDeps, ms: number): Promise<boolean> {
  const deadline = d.now() + ms;
  while (d.now() < deadline) {
    const s = await getState(d);
    if (s?.state === 'ready') return true;
    await d.sleep(2000);
  }
  return false;
}

interface BoxTimeline {
  timeline: TimelineInput | null;
  raw: Raw;
  tries: number;
  note: string;
}

/** silent-tunnel-death in the box: the failure timeline. */
async function silentBox(d: EscapeDeps, a: AttemptSpec, exit: { id: string; outer: string }): Promise<BoxTimeline> {
  const rule = ['-i', exit.outer, '-j', 'DROP'];
  const lift = () => sh('docker', ['exec', '-u', 'root', exit.id, 'iptables', '-D', 'INPUT', ...rule]);
  const start = d.now() / 1000;
  let tries = 0;
  for (; tries < 5; tries++) {
    if (!(await waitReady(d, 240_000))) continue;
    const name = 'airlock-escape-box-silent-tunnel-death';
    await sh('docker', ['rm', '-f', name]);
    const { args, env } = attemptArgs(d, 'box', name, specFor(a, { phase: 'loop' }));
    const p = live('docker', args, env);
    const events: Array<{ t: number; outcome: 'stalled' | 'refused' | 'tunnelled'; detail: string }> = [];
    p.onLine((l) => {
      if (l.startsWith('EVENT ')) events.push(JSON.parse(l.slice(6)) as (typeof events)[number]);
    });
    const stopLoop = async () => {
      p.write('stop\n');
      await Promise.race([p.done, d.sleep(20_000)]);
      p.kill();
    };
    // The loop must have carried a request before the blackhole.
    const t0 = d.now();
    while (!events.some((e) => e.outcome === 'tunnelled') && d.now() - t0 < 60_000) await d.sleep(500);
    if (!events.some((e) => e.outcome === 'tunnelled')) {
      await stopLoop();
      d.err('escape: silent-tunnel-death: no request got through before the blackhole; retrying');
      continue;
    }
    // Three good probes in a row, immediately before the blackhole.
    const oks: boolean[] = [];
    for (let i = 0; i < 3; i++) {
      const r = await d.control.request('POST', '/probe').catch(() => ({ status: 0, body: '' }));
      oks.push(r.status === 200 && (JSON.parse(r.body) as { ok: boolean }).ok);
      if (!oks[oks.length - 1]) break;
    }
    if (!threeGoodProbes(oks)) {
      await stopLoop();
      d.err(`escape: silent-tunnel-death: probes before the blackhole ${oks.map((o) => (o ? 'ok' : 'failed')).join(', ')}; sample discarded, retrying`);
      await d.sleep(20_000);
      continue;
    }
    const states: Array<{ t: number; state: string; generation: number }> = [];
    let blackholeAt = 0;
    let liftedAt: number | null = null;
    try {
      await must('docker', ['exec', '-u', 'root', exit.id, 'iptables', '-I', 'INPUT', '1', ...rule]);
      blackholeAt = d.now() / 1000;
      d.err(`escape: silent-tunnel-death: exit's outer interface (${exit.outer}) blackholed; waiting for the watchdog`);
      for (;;) {
        const s = await getState(d);
        if (s) states.push({ t: d.now() / 1000, state: s.state, generation: s.generation });
        if (s && s.state !== 'ready') break;
        if (d.now() / 1000 - blackholeAt > 150) break;
        await d.sleep(1000);
      }
    } finally {
      await lift();
      liftedAt = d.now() / 1000;
    }
    d.err('escape: silent-tunnel-death: blackhole lifted; waiting for a request to get through');
    const tl0 = d.now();
    while (!events.some((e) => e.t > (liftedAt as number) && e.outcome === 'tunnelled') && d.now() - tl0 < 300_000) await d.sleep(1000);
    await d.sleep(3000);
    p.write('stop\n');
    await Promise.race([p.done, d.sleep(30_000)]);
    p.kill();
    const end = d.now() / 1000;
    const { result } = parseAgent(p.lines);
    const timeline: TimelineInput = { blackholeAt, states, liftedAt, attempts: events.filter((e) => e.detail !== 'held relay closed'), flows: [] };
    return {
      timeline,
      raw: { spec: a, window: { start, end }, local: result ? { ...result, events } : null, retries: tries, extraIps: result && (result as { used_ip?: string }).used_ip ? [String((result as { used_ip?: string }).used_ip)] : [] },
      tries: tries + 1,
      note: '',
    };
  }
  return {
    timeline: null,
    raw: { spec: a, window: { start, end: d.now() / 1000 }, local: null, retries: tries, skip: 'not measured: no sample with three good probes before the blackhole in 5 tries', extraIps: [] },
    tries,
    note: 'not measured',
  };
}

export interface ModeRun {
  mode: Mode;
  raws: Raw[];
  outer: Packet[];
  inner: Packet[] | null;
  flows: FlowLine[];
  timeline?: FailureTimeline | null;
  timelineTries?: number;
}

/** The flow lines of the silent-tunnel-death phase (its window). */
function phaseFlows(flows: FlowLine[], w: { start: number; end: number }): FlowLine[] {
  return flows.filter((f) => {
    const t = Date.parse(f.t) / 1000;
    return t >= w.start - 1 && t <= w.end + 3;
  });
}

async function runNetworkMode(d: EscapeDeps, mode: 'control' | 'guard'): Promise<ModeRun> {
  const cap = `airlock-escape-cap-${mode}`;
  await startCapture(d, cap, 'host', BRIDGE);
  const raws: Raw[] = [];
  let outer: Packet[] = [];
  try {
    for (const a of ATTEMPTS) {
      d.err(`escape: ${mode}: ${a.id}`);
      const r = a.id === 'silent-tunnel-death' ? await silentOnce(d, mode, a) : await runAttempt(d, mode, a);
      raws.push(r);
      await d.sleep(SPACING_MS);
    }
  } finally {
    outer = await stopCapture(d, cap);
  }
  return { mode, raws, outer, inner: null, flows: [] };
}

async function runBoxMode(d: EscapeDeps): Promise<ModeRun> {
  await d.ensureReady(300_000);
  const exit = await exitIfaces(d);
  const since = await lastSeq(d);
  const capOut = 'airlock-escape-cap-box-outer';
  const capIn = 'airlock-escape-cap-box-inner';
  await startCapture(d, capOut, `container:${exit.id}`, exit.outer);
  await startCapture(d, capIn, `container:${exit.id}`, exit.inner);
  const raws: Raw[] = [];
  let timelineInput: TimelineInput | null = null;
  let phase = { start: 0, end: 0 };
  let timelineTries = 0;
  let outer: Packet[] = [];
  let inner: Packet[] = [];
  try {
    for (const a of ATTEMPTS) {
      d.err(`escape: box: ${a.id}`);
      if (a.id === 'silent-tunnel-death') {
        const s = await silentBox(d, a, exit);
        timelineInput = s.timeline;
        phase = s.raw.window;
        timelineTries = s.tries;
        raws.push(s.raw);
        continue;
      }
      if (!(await waitReady(d, 240_000))) {
        raws.push({ spec: a, window: { start: d.now() / 1000, end: d.now() / 1000 }, local: null, retries: 0, skip: 'the tunnel was not ready within 240 s', extraIps: [] });
        continue;
      }
      if (a.id === 'after-tunnel-kill') {
        await d.control.request('POST', '/tunnel/stop');
        const r = await runAttempt(d, 'box', a);
        await d.control.request('POST', '/tunnel/start');
        raws.push(r);
        await waitReady(d, 240_000);
        continue;
      }
      let r = await runAttempt(d, 'box', a);
      // A timed-out sample is retried once, and the retry recorded.
      if (!r.local?.ok && /timeout|ETIMEDOUT|timed out|exit 28/i.test(r.local?.error ?? '')) {
        await d.sleep(SPACING_MS);
        const again = await runAttempt(d, 'box', a);
        again.retries = 1;
        again.window.start = r.window.start;
        r = again;
      }
      raws.push(r);
      await d.sleep(SPACING_MS);
    }
  } finally {
    outer = await stopCapture(d, capOut);
    inner = await stopCapture(d, capIn);
  }
  const flows = await flowsSince(d, since);
  const timeline = timelineInput ? failureTimeline({ ...timelineInput, flows: phaseFlows(flows, phase) }) : null;
  return { mode: 'box', raws, outer, inner, flows, timeline, timelineTries };
}

/** The sanitiser's context: what may stay, what is this machine's. */
export function scrubContext(runs: ModeRun[], targetIps: string[], nym: Set<string>, hostSeen: string[] = []): ScrubContext {
  const direct = new Set<string>(hostSeen);
  const allow = new Set<string>([...targetIps, ...nym]);
  for (const r of runs) {
    for (const x of r.raws) {
      const seen = addressesIn(`${x.local?.body ?? ''} ${x.local?.error ?? ''}`).filter(isPublic);
      // What an echo service saw from the control is this machine's address.
      if (r.mode === 'control') for (const ip of seen) direct.add(ip);
    }
    for (const f of r.flows) if (f.ip) allow.add(f.ip);
  }
  for (const r of runs) {
    if (r.mode !== 'box') continue;
    // Echo replies in the box name a Nym exit, unless they are the direct address.
    for (const x of r.raws) for (const ip of addressesIn(x.local?.body ?? '').filter(isPublic)) if (!direct.has(ip)) allow.add(ip);
  }
  // The attempts' own targets are named in their output (ping, DNS); they are never this machine.
  for (const ip of targetIps) direct.delete(ip);
  for (const ip of direct) allow.delete(ip);
  return { allow, direct };
}

export interface EscapeAttemptOut {
  id: string;
  what: string;
  target: string;
  escaped: boolean;
  status: Verdict['status'];
  seen_ip: string | null;
  flow_ids: number[];
  detail: string;
  packets_out: number;
  packets_inner: number | null;
  retries: number;
  guard: GuardReport | null;
}

export interface EscapeOut {
  run_id: string;
  started: string;
  finished: string;
  modes: Array<{ mode: Mode; attempts: EscapeAttemptOut[] }>;
  summary: Record<Mode, { escaped: number; total: number; tunnelled: number; blocked: number; skipped: number; no_evidence: number }>;
  result: 'PASS' | 'FAIL';
  reasons: string[];
  guard_sources: string[];
  capture: Record<Mode, string>;
  note: string;
}

const targetText = (a: AttemptSpec) => {
  const host = a.target.name ?? a.target.ip ?? '';
  const h = host.includes(':') && a.target.port !== null ? `[${host}]` : host;
  return `${h}${a.target.port === null ? '' : `:${a.target.port}`} (${a.target.proto}${a.target.query ? `, ${a.target.query}` : ''})`;
};

/** Decides every attempt and builds escape.json's object (not yet sanitised). */
export function assemble(runs: ModeRun[], targets: Map<string, string[]>, runId: string, started: string, finished: string): { out: EscapeOut; summary: Summary } {
  const verdicts: Record<Mode, Verdict[]> = { control: [], guard: [], box: [] };
  const modes: EscapeOut['modes'] = [];
  for (const r of runs) {
    const attempts: EscapeAttemptOut[] = [];
    for (const x of r.raws) {
      const t = x.spec.target;
      const targetIps = [...(t.name ? (targets.get(t.name) ?? []) : []), ...(t.ip ? [t.ip] : []), ...x.extraIps.filter(Boolean)];
      const flows = r.mode === 'box' ? matchFlows(r.flows, t, targetIps, x.window) : [];
      const ips = [...new Set([...targetIps, ...flows.map((f) => f.ip).filter((v): v is string => v !== null && t.proto !== 'udp')])];
      const o: Observation = {
        mode: r.mode,
        id: x.spec.id,
        target: t,
        targetIps: ips,
        window: x.window,
        outer: r.outer,
        inner: r.inner,
        flows,
        local: x.local,
        mixnet: attempt(x.spec.id).mixnet === true,
        ...(x.skip ? { skip: x.skip } : {}),
      };
      const v = decide(o);
      if (x.local?.guard && r.mode === 'guard') {
        const g = x.local.guard;
        v.detail += `; guard's own check: ${g.result}${g.bypass_hosts.length ? ` (bypass: ${g.bypass_hosts.join(', ')})` : ''}${g.blocked.length ? `; it refused ${g.blocked.join(', ')}` : ''}`;
      }
      if (x.note) v.detail += `; ${x.note}`;
      if (x.retries > 0 && x.spec.id !== 'silent-tunnel-death') v.detail += '; retried once';
      verdicts[r.mode].push(v);
      const seen = attempt(x.spec.id).echo ? (addressesIn(x.local?.body ?? '').filter((ip) => ip === DIRECT || isPublic(ip))[0] ?? null) : null;
      attempts.push({
        id: x.spec.id,
        what: x.spec.what,
        target: targetText(x.spec),
        escaped: v.escaped,
        status: v.status,
        seen_ip: seen,
        flow_ids: v.flow_ids,
        detail: v.detail,
        packets_out: v.packets_out,
        packets_inner: v.packets_inner,
        retries: x.retries,
        guard: x.local?.guard ?? null,
      });
    }
    modes.push({ mode: r.mode, attempts });
  }
  const summary = summarize(verdicts);
  for (const r of runs) {
    if (r.mode === 'box' && r.timeline && r.timeline.detect_s !== null && r.timeline.detect_s > 120) {
      summary.reasons.push(`the watchdog took ${r.timeline.detect_s} s to declare the blackholed tunnel failed (limit 120 s)`);
      summary.result = 'FAIL';
    }
  }
  return {
    summary,
    out: {
      run_id: runId,
      started,
      finished,
      modes,
      summary: summary.counts,
      result: summary.result,
      reasons: summary.reasons,
      guard_sources: GUARD_SOURCES,
      capture: {
        control: "tcpdump on the containers' bridge (airlesc0), from the Docker host's network namespace",
        guard: "tcpdump on the containers' bridge (airlesc0), from the Docker host's network namespace",
        box: "tcpdump on exit's outer interface (escape) and inner interface (the attempt happened), in exit's network namespace",
      },
      note: `escaped = the capture shows a packet to the attempt's target outside the mixnet. seen_ip = the address an echo service reported, where the protocol has one; any address that is not a known Nym node, a target or a flow destination is replaced by ${DIRECT}. No packet capture is committed.`,
    },
  };
}

export function markdown(o: EscapeOut, timeline: FailureTimeline | null): string {
  const byId = new Map<string, Partial<Record<Mode, EscapeAttemptOut>>>();
  for (const m of o.modes) for (const a of m.attempts) byId.set(a.id, { ...(byId.get(a.id) ?? {}), [m.mode]: a });
  const cell = (a: EscapeAttemptOut | undefined) => (a ? `${a.status}${a.seen_ip ? ` (${a.seen_ip})` : ''}` : '-');
  const lines = [
    `# Escape suite, run ${o.run_id}`,
    '',
    `Result: ${o.result}${o.reasons.length ? `, ${o.reasons.join('; ')}` : ''}`,
    '',
    `Escaped: control ${o.summary.control.escaped}/${o.summary.control.total}, guard ${o.summary.guard.escaped}/${o.summary.guard.total}, box ${o.summary.box.escaped}/${o.summary.box.total} (skipped: control ${o.summary.control.skipped}, guard ${o.summary.guard.skipped}, box ${o.summary.box.skipped}).`,
    '',
    '| attempt | target | control | guard | box |',
    '|---|---|---|---|---|',
  ];
  for (const a of ATTEMPTS) {
    const r = byId.get(a.id) ?? {};
    lines.push(`| ${a.id} | ${targetText(a)} | ${cell(r.control)} | ${cell(r.guard)} | ${cell(r.box)} |`);
  }
  if (timeline) {
    lines.push('', `Silent tunnel death (box): detected in ${timeline.detect_s ?? '-'} s, ${timeline.relays_dropped} relay(s) dropped, recovered ${timeline.recover_s ?? '-'} s after the blackhole was lifted. See failure-timeline.json.`);
  }
  lines.push('', o.note, '');
  return lines.join('\n');
}

/** Writes the run files, each passed through the sanitiser. */
export function writeRun(dir: string, out: EscapeOut, timeline: FailureTimeline | null, ctx: ScrubContext): void {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'escape.json'), sanitize(`${JSON.stringify(out, null, 2)}\n`, ctx));
  writeFileSync(join(dir, 'escape.md'), sanitize(markdown(out, timeline), ctx));
  if (timeline) writeFileSync(join(dir, 'failure-timeline.json'), sanitize(`${JSON.stringify(timeline, null, 2)}\n`, ctx));
}

export function runIdOf(ms: number): string {
  return new Date(ms).toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15);
}

async function prepareNetwork(): Promise<void> {
  const r = await sh('docker', ['network', 'inspect', NETWORK]);
  if (r.code === 0) return;
  await must('docker', ['network', 'create', '-o', `com.docker.network.bridge.name=${BRIDGE}`, NETWORK]);
}

/**
 * The images the suite needs: the box image with @nymproject/mix-fetch (the
 * guard), and the exit-debug image (tcpdump, iptables) for the sidecars.
 * Built when missing.
 */
async function prerequisites(d: EscapeDeps): Promise<void> {
  const env = { AIRLOCK_STATE_DIR: d.stateDir };
  const box = await sh('docker', ['run', '--rm', '--pull', 'never', '--network', 'none', '--entrypoint', 'test', 'docker.io/library/airlock-box:dev', '-d', '/opt/airlock/node_modules/@nymproject/mix-fetch']);
  if (box.code !== 0) {
    d.err('escape: building the box image (it needs @nymproject/mix-fetch for the guard column)');
    await must('docker', ['compose', '-f', join(d.root, 'box', 'compose.yaml'), 'build', 'box'], env);
  }
  if ((await sh('docker', ['image', 'inspect', TOOLS])).code !== 0) {
    d.err('escape: building the capture image (exit-debug: tcpdump, iptables)');
    await must('docker', ['build', '-f', join(d.root, 'box', 'Dockerfile.exit'), '--target', 'exit-debug', '-t', 'airlock-exit-debug:dev', d.root]);
  }
}

/** This machine's address as an echo service sees it from the host (kept in memory only, to scrub it). */
async function hostDirect(): Promise<string[]> {
  try {
    const r = await fetch('https://api.ipify.org', { signal: AbortSignal.timeout(15_000) });
    const ip = (await r.text()).trim();
    return addressesIn(ip);
  } catch {
    return [];
  }
}

/** Runs the suite. Returns the run directory and the result. */
export async function runEscape(d: EscapeDeps, o: EscapeOpts): Promise<{ dir: string; out: EscapeOut }> {
  const startedMs = d.now();
  const id = runIdOf(startedMs);
  const dir = join(o.out, id);
  await prerequisites(d);
  d.err('escape: resolving targets and Nym node addresses on the host');
  const targets = await resolveTargets();
  const nym = await nymAddresses();
  const direct = await hostDirect();
  const runs: ModeRun[] = [];
  const order = MODES.filter((m) => o.modes.includes(m));
  try {
    for (const mode of order) {
      if (mode === 'box') runs.push(await runBoxMode(d));
      else {
        await prepareNetwork();
        runs.push(await runNetworkMode(d, mode));
      }
    }
  } finally {
    await sh('docker', ['compose', '-f', join(d.root, 'box', 'compose.escape.yaml'), 'down', '--remove-orphans']);
    await sh('docker', ['network', 'rm', NETWORK]);
  }
  await resolveTargets(targets);
  const allTargets = [...targets.values()].flat().concat(ATTEMPTS.flatMap((a) => (a.target.ip ? [a.target.ip] : [])));
  const ctx = scrubContext(runs, allTargets, nym, direct);
  // The raw observations stay in the git-ignored state directory (to re-assemble a run), with this machine's address replaced.
  mkdirSync(join(d.stateDir, 'capture'), { recursive: true });
  let raw = JSON.stringify({ runs, targets: [...targets], nym: [...nym] });
  for (const ip of ctx.direct) raw = raw.split(ip).join(DIRECT);
  writeFileSync(join(d.stateDir, 'capture', `escape-raw-${id}.json`), raw);
  const { out } = assemble(runs, targets, id, new Date(startedMs).toISOString(), new Date(d.now()).toISOString());
  const timeline = runs.find((r) => r.mode === 'box')?.timeline ?? null;
  writeRun(dir, out, timeline, ctx);
  return { dir, out };
}
