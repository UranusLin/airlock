// Running one program in the box (or in the control container) from the
// host, with the evidence around it: a capture of exit's outer interface for
// the whole run (classified like the escape suite's outer-destinations.json:
// any destination that is not Nym infrastructure fails the run), and the
// flow-log lines written while it ran. Used by `airlock agent` and
// `airlock measure`.

import { join } from 'node:path';

import {
  Cleanup,
  classifyOuter,
  aggregateOuter,
  EscapeInterrupted,
  exitIfaces,
  flowsSince,
  imageId,
  nymAddresses,
  NYM_API_HOSTS,
  REAL_IO,
  resolveAll,
  startCapture,
  stopCapture,
} from '@airlock/escape';
import type { CaptureStatus, Ctx, EscapeDeps, FlowLine, Io, Known, Live, OuterDestinations } from '@airlock/escape';

export type StageDeps = Pick<EscapeDeps, 'root' | 'stateDir' | 'control' | 'ensureReady' | 'err' | 'now' | 'sleep' | 'onInterrupt' | 'nymNodes' | 'resolve'> & {
  io?: Io;
};

export interface InBoxOpts {
  /** Container name (removed before and after). */
  name: string;
  /** [host path, container path, 'ro'] bind mounts. */
  mounts: Array<[string, string]>;
  /** Variables passed by name only (`-e NAME`): their values come from this process's environment and never appear on a command line. */
  passByName: string[];
  /** Non-secret variables passed with their values. */
  env: Record<string, string>;
  argv: string[];
  timeoutMs: number;
  onLine?: (l: string) => void;
}

export interface OuterSummary extends OuterDestinations {
  result: 'PASS' | 'FAIL';
  interface: string;
  /** How the capture read back (absent in files written before the review of Tasks 5b to 7). */
  capture?: CaptureStatus;
}

export interface BoxRun {
  code: number;
  lines: string[];
  errTail: string;
  /** The flow log's last seq before the run. */
  since: number;
  flows: FlowLine[];
  outer: OuterSummary;
  exitImage: string | null;
  boxImage: string | null;
  /** The flow log went quiet before it was read (open relays are logged when they end, up to the 10 s linger after the box exits). */
  settled: boolean;
}

/** Waits until no new flow line has appeared for `quietMs` (at most `maxMs`), then returns the lines after `since`. */
export async function settledFlows(
  d: StageDeps,
  since: number,
  quietMs = 12_000,
  maxMs = 90_000,
  everyMs = 2_000,
): Promise<{ flows: FlowLine[]; settled: boolean }> {
  const start = d.now();
  let flows = (await flowsSince(d as EscapeDeps, since)).filter((l) => l.seq > since);
  let changed = d.now();
  while (d.now() - start < maxMs) {
    if (d.now() - changed >= quietMs) return { flows, settled: true };
    await d.sleep(everyMs);
    const next = (await flowsSince(d as EscapeDeps, since)).filter((l) => l.seq > since);
    if (next.length !== flows.length) {
      flows = next;
      changed = d.now();
    }
  }
  return { flows, settled: false };
}

const BOX_IMAGE = 'docker.io/library/airlock-box:dev';

/** Every sealed box's address on the inner network (fixed in box/compose.yaml; Docker refuses a second container on it while one runs). */
export const BOX_ADDRESS = '10.77.0.10';

/**
 * Puts the box address in identity-required mode at exit (`POST
 * /identity-required/<address>`): from then on a proxy request without a
 * valid label, and any redirected connection, from the box is refused
 * `identity_required`. Throws if exit does not confirm. Returns the undo
 * (`DELETE`), which the caller runs once the box has exited.
 */
export async function requireIdentity(control: StageDeps['control']): Promise<() => Promise<void>> {
  const r = await control.request('POST', `/identity-required/${BOX_ADDRESS}`);
  if (r.status !== 200) throw new Error(`exit did not put the box in identity-required mode (HTTP ${r.status}: ${r.body.trim().slice(0, 120)})`);
  let done = false;
  return async () => {
    if (done) return;
    done = true;
    await control.request('DELETE', `/identity-required/${BOX_ADDRESS}`);
  };
}

export const CLASSES: Record<string, string> = {
  'nym-gateway': "an address in the Nym API's node directory (/api/v1/nym-nodes/described): the entry gateway the Nym client connects to",
  'nym-api': 'an address of a Nym API host (nym-network-defaults 4.0.0 NYM_APIS and their front hosts): topology and exit discovery',
  'nym-client-resolver': "a public resolver the Nym client's own HTTP client uses to look up the Nym API (hickory QUAD9/CLOUDFLARE, ports 443/853)",
  other: 'anything else: fails the run',
};

export async function knownNym(d: StageDeps): Promise<Known> {
  const api = await resolveAll(d as EscapeDeps, NYM_API_HOSTS);
  const k: Known = { gateways: new Set(await (d.nymNodes ?? nymAddresses)()), api: new Set(), apiNames: new Map() };
  addApi(k, api);
  return k;
}

/** Adds resolved Nym API host addresses, remembering which names each came from. */
export function addApi(k: Known, byName: Map<string, string[]>): void {
  for (const [name, ips] of byName) {
    for (const ip of ips) {
      k.api.add(ip);
      const names = k.apiNames?.get(ip) ?? [];
      if (!names.includes(name)) k.apiNames?.set(ip, [...names, name].sort());
    }
  }
}

function composeRun(d: StageDeps, file: 'compose.yaml' | 'compose.control.yaml', o: InBoxOpts, mode: 'box' | 'control'): string[] {
  const args = ['compose', '-f', join(d.root, 'box', file), '--progress', 'quiet', 'run', '--rm', '-T', '--name', o.name];
  if (mode === 'box') args.push('--no-deps');
  for (const [h, c] of o.mounts) args.push('-v', `${h}:${c}:ro`);
  for (const n of o.passByName) args.push('-e', n);
  for (const [k, v] of Object.entries(o.env)) args.push('-e', `${k}=${v}`);
  args.push('-e', `AIRLOCK_RUN_MODE=${mode}`, 'box', ...o.argv);
  return args;
}

/** The docker arguments for a box run (exported for tests: no secret value in them). */
export function boxArgs(d: StageDeps, o: InBoxOpts): string[] {
  return composeRun(d, 'compose.yaml', o, 'box');
}

async function runLive(x: Ctx, args: string[], o: InBoxOpts): Promise<{ code: number; lines: string[]; errTail: string }> {
  const env = { AIRLOCK_STATE_DIR: x.d.stateDir };
  await x.io.sh('docker', ['rm', '-f', o.name]);
  const p: Live = x.io.live('docker', args, env);
  if (o.onLine) p.onLine(o.onLine);
  x.c.hold(`container:${o.name}`, async () => {
    p.kill();
    await x.io.sh('docker', ['rm', '-f', o.name]);
  });
  const limit = setTimeout(() => p.kill(), o.timeoutMs);
  let code: number;
  try {
    code = await x.c.race(p.done);
  } finally {
    clearTimeout(limit);
    await x.c.release(`container:${o.name}`);
  }
  return { code, lines: p.lines, errTail: p.errTail() };
}

/** Runs `o.argv` once in the box with exit's outer interface captured; returns its output, its flow lines and the outer destinations. */
export async function inBox(d: StageDeps, o: InBoxOpts): Promise<BoxRun> {
  const io = d.io ?? REAL_IO;
  const c = new Cleanup(d.sleep);
  const x: Ctx = { d: d as EscapeDeps, io, c, targets: new Map() };
  const off = d.onInterrupt?.((sig) => {
    d.err(`${o.name}: ${sig}: stopping; undoing ${c.keys().join(', ') || 'nothing'}`);
    c.abort(sig);
  });
  const cap = `${o.name}-cap-outer`;
  try {
    await c.race(d.ensureReady(300_000));
    const exit = await exitIfaces(x);
    const exitImage = (await io.sh('docker', ['inspect', '-f', '{{.Image}}', exit.id])).stdout.trim() || null;
    const boxImage = await imageId(x, BOX_IMAGE);
    const since = (await flowsSince(d as EscapeDeps, 0)).reduce((m, l) => Math.max(m, l.seq), 0);
    const known = await knownNym(d);
    let read: Awaited<ReturnType<typeof stopCapture>> = { packets: [], status: { read_exit: null, packets: 0, ok: false, error: 'not read back' } };
    let r: { code: number; lines: string[]; errTail: string };
    try {
      await startCapture(x, cap, `container:${exit.id}`, exit.outer);
      if (o.env['AIRLOCK_IDENTITY']) {
        const undo = await requireIdentity(d.control);
        c.hold('identity-required', undo);
      }
      try {
        r = await runLive(x, boxArgs(d, o), o);
      } finally {
        await c.release('identity-required');
      }
    } finally {
      read = await stopCapture(x, cap);
    }
    // The answers of CDN names rotate: what the host resolves at the end counts too.
    addApi(known, await resolveAll(d as EscapeDeps, NYM_API_HOSTS));
    const outer = classifyOuter(aggregateOuter(read.packets, exit.outerAddress), known);
    const { flows, settled } = await settledFlows(d, since);
    return {
      ...r,
      since,
      flows,
      settled,
      outer: {
        ...outer,
        capture: read.status,
        result: outer.other.length === 0 && read.status.ok ? 'PASS' : 'FAIL',
        interface: "exit's outer interface, for the whole run",
      },
      exitImage,
      boxImage,
    };
  } finally {
    await c.undoAll();
    off?.();
    // eslint-disable-next-line no-unsafe-finally -- deliberate: an interrupt replaces the stage's return value or error, so the caller always sees EscapeInterrupted
    if (c.aborted) throw new EscapeInterrupted(c.aborted.signal);
  }
}

/**
 * Runs `fn` (host-side work, no box) with exit's outer interface captured,
 * and classifies what was seen there like a box run's outer check.
 */
export async function withOuterCapture<T>(d: StageDeps, name: string, fn: () => Promise<T>): Promise<{ value: T; outer: OuterSummary }> {
  const io = d.io ?? REAL_IO;
  const c = new Cleanup(d.sleep);
  const x: Ctx = { d: d as EscapeDeps, io, c, targets: new Map() };
  const off = d.onInterrupt?.((sig) => {
    d.err(`${name}: ${sig}: stopping; undoing ${c.keys().join(', ') || 'nothing'}`);
    c.abort(sig);
  });
  const cap = `${name}-cap-outer`;
  try {
    const exit = await exitIfaces(x);
    const known = await knownNym(d);
    let read: Awaited<ReturnType<typeof stopCapture>> = { packets: [], status: { read_exit: null, packets: 0, ok: false, error: 'not read back' } };
    let value: T;
    try {
      await startCapture(x, cap, `container:${exit.id}`, exit.outer);
      value = await c.race(fn());
    } finally {
      read = await stopCapture(x, cap);
    }
    addApi(known, await resolveAll(d as EscapeDeps, NYM_API_HOSTS));
    const outer = classifyOuter(aggregateOuter(read.packets, exit.outerAddress), known);
    return {
      value,
      outer: {
        ...outer,
        capture: read.status,
        result: outer.other.length === 0 && read.status.ok ? 'PASS' : 'FAIL',
        interface: `exit's outer interface, while ${name} ran`,
      },
    };
  } finally {
    await c.undoAll();
    off?.();
    // eslint-disable-next-line no-unsafe-finally -- deliberate: an interrupt replaces the stage's return value or error, so the caller always sees EscapeInterrupted
    if (c.aborted) throw new EscapeInterrupted(c.aborted.signal);
  }
}

/** Runs `o.argv` once in the control container (the direct path; not tunnelled, nothing captured). */
export async function inControl(d: StageDeps, o: InBoxOpts): Promise<{ code: number; lines: string[]; errTail: string }> {
  const io = d.io ?? REAL_IO;
  const c = new Cleanup(d.sleep);
  const x: Ctx = { d: d as EscapeDeps, io, c, targets: new Map() };
  const off = d.onInterrupt?.((sig) => c.abort(sig));
  try {
    return await runLive(x, composeRun(d, 'compose.control.yaml', o, 'control'), o);
  } finally {
    await c.undoAll();
    off?.();
    // eslint-disable-next-line no-unsafe-finally -- deliberate: an interrupt replaces the stage's return value or error, so the caller always sees EscapeInterrupted
    if (c.aborted) throw new EscapeInterrupted(c.aborted.signal);
  }
}
