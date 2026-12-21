// `airlock measure`: the measurements the report's Parts 2 and 4 need.
// - In the box (exit's outer interface captured meanwhile): the echo
//   service through the mixnet, then every latency flow.
// - In the control container (an ordinary network, the same image): every
//   latency flow directly.
// - On this machine: the same echo service directly, kept in memory and
//   compared there; only 203.0.113.7 is written.
// Writes runs/<id>/latency.json (raw samples) and sourceip.json.

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { inBox, inControl, knownNym, scrubber } from '@airlock/agent';
import type { StageDeps } from '@airlock/agent';
import { addressesIn, gitState, REAL_IO, sanitize } from '@airlock/escape';

import type { LatencyFile, SourceIpFile, TunnelSetup } from './files.js';
import { CAP, FLOWS, stats, WANT } from './latency.js';
import type { FlowResult, Sample } from './latency.js';
import { sourceIpRecord } from './sourceip.js';

export const ECHO_SERVICES = ['https://api.ipify.org', 'https://icanhazip.com', 'https://checkip.amazonaws.com'];
export const TIMEOUT_MS = 30_000;
export const PAUSE_MS = 500;
export const FAST_FAIL_PAUSE_MS = 10_000;

/** The longest a sampler can run: every flow to its cap, each attempt timing out, plus ten minutes. */
export function samplerLimitMs(flows: number, cap: number): number {
  return flows * cap * (TIMEOUT_MS + PAUSE_MS) + 10 * 60_000;
}

const PK = '/opt/airlock/pk';

export interface MeasureOpts {
  out: string;
  id: string;
  want?: number;
  cap?: number;
  env?: Record<string, string | undefined>;
  tunnelSetup?: TunnelSetup | null;
}

export interface Parsed {
  node: string | null;
  samples: Map<string, Sample[]>;
  skips: Map<string, string>;
  echo: { service: string | null; ip: string | null; tries: Array<{ service: string; ok: boolean; ms: number; error: string | null }> } | null;
}

export function parseSampler(lines: string[]): Parsed {
  const p: Parsed = { node: null, samples: new Map(), skips: new Map(), echo: null };
  for (const l of lines) {
    const sp = l.indexOf(' ');
    if (sp < 0) continue;
    const tag = l.slice(0, sp);
    let v: Record<string, unknown>;
    try {
      v = JSON.parse(l.slice(sp + 1)) as Record<string, unknown>;
    } catch {
      continue;
    }
    if (tag === 'META') p.node = (v['node'] as string) ?? null;
    else if (tag === 'ECHO') p.echo = v as Parsed['echo'];
    else if (tag === 'SKIP') p.skips.set(v['flow'] as string, v['reason'] as string);
    else if (tag === 'SAMPLE') {
      const f = v['flow'] as string;
      const s = { n: v['n'], t: v['t'], ms: v['ms'], ok: v['ok'], timeout: v['timeout'], error: v['error'] } as Sample;
      p.samples.set(f, [...(p.samples.get(f) ?? []), s]);
    }
  }
  return p;
}

/** One flow's result from both paths; a flow skipped on either path is skipped. */
export function flowResults(box: Parsed, direct: Parsed, want: number, cap: number): FlowResult[] {
  return FLOWS.map((f) => {
    const skip = box.skips.get(f.id) ?? direct.skips.get(f.id) ?? null;
    if (skip) return { id: f.id, what: f.what, chain: f.chain, skipped: skip, mixnet: null, direct: null };
    return {
      id: f.id,
      what: f.what,
      chain: f.chain,
      skipped: null,
      mixnet: stats(box.samples.get(f.id) ?? [], want, cap),
      direct: stats(direct.samples.get(f.id) ?? [], want, cap),
    };
  });
}

export async function runMeasure(
  d: StageDeps & { hostEcho?: (service: string) => Promise<string | null> },
  o: MeasureOpts,
): Promise<{ latency: LatencyFile; sourceip: SourceIpFile }> {
  const env = o.env ?? process.env;
  const want = o.want ?? WANT;
  const cap = o.cap ?? CAP;
  const dir = join(o.out, o.id);
  mkdirSync(dir, { recursive: true });
  const git = await gitState(d.io ?? REAL_IO, d.root);
  const started = new Date(d.now()).toISOString();
  const passByName = env['AIRLOCK_AGENT_PK'] ? ['AIRLOCK_AGENT_PK'] : [];
  const mounts: Array<[string, string]> = [
    [join(d.root, 'packages', 'report', 'box'), `${PK}/report/box`],
    [join(d.root, 'packages', 'agent', 'box'), `${PK}/agent/box`],
  ];
  const spec = (echo: string[]) =>
    JSON.stringify({ flows: FLOWS.map((f) => f.id), want, cap, timeoutMs: TIMEOUT_MS, pauseMs: PAUSE_MS, fastFailPauseMs: FAST_FAIL_PAUSE_MS, echo });
  const limit = samplerLimitMs(FLOWS.length, cap) + 5 * 60_000;
  const progress = (path: string) => (l: string) => {
    if (l.startsWith('SAMPLE ')) {
      const s = JSON.parse(l.slice(7)) as Sample & { flow: string };
      if (s.n % 10 === 0 || !s.ok) d.err(`measure: ${path}: ${s.flow} #${s.n} ${s.ok ? `${s.ms} ms` : `failed (${(s.error ?? '').slice(0, 80)})`}`);
    }
  };
  d.err('measure: in the box (mixnet): echo service, then the latency flows');
  const box = await inBox(d, {
    name: 'airlock-measure',
    mounts,
    passByName,
    env: {},
    argv: ['node', `${PK}/report/box/latency.ts`, spec(ECHO_SERVICES)],
    timeoutMs: limit,
    onLine: progress('mixnet'),
  });
  d.err('measure: in the control container (direct, NOT tunnelled): the latency flows');
  const ctl = await inControl(d, {
    name: 'airlock-measure-direct',
    mounts,
    passByName,
    env: {},
    argv: ['node', `${PK}/report/box/latency.ts`, spec([])],
    timeoutMs: limit,
    onLine: progress('direct'),
  });
  const pb = parseSampler(box.lines);
  const pc = parseSampler(ctl.lines);
  for (const [path, p, r] of [
    ['mixnet', pb, box],
    ['direct', pc, ctl],
  ] as const) {
    if (p.node === null)
      throw new Error(`the ${path} sampler did not start (exit code ${r.code}): ${r.errTail.split('\n').filter(Boolean).slice(-2).join(' | ').slice(0, 300)}`);
    if (r.code !== 0)
      d.err(`measure: warning: the ${path} sampler exited ${r.code}; its flows keep the samples they have (and are marked incomplete if short)`);
  }

  // Source IP: the same service directly from this machine; compared here, in memory.
  const service = pb.echo?.service ?? null;
  const tries: SourceIpFile['tries'] = (pb.echo?.tries ?? []).map((t) => ({ path: 'mixnet' as const, ...t }));
  let direct: string | null = null;
  if (service) {
    const t0 = d.now();
    try {
      direct = await (d.hostEcho ?? hostEcho)(service);
      tries.push({ path: 'direct', service, ok: direct !== null, ms: d.now() - t0, error: direct ? null : 'no address in the answer' });
    } catch (e) {
      tries.push({ path: 'direct', service, ok: false, ms: d.now() - t0, error: e instanceof Error ? e.message : String(e) });
    }
  }
  const known = await knownNym(d);
  const sourceip = sourceIpRecord(o.id, service, pb.echo?.ip ?? null, direct, known.gateways, tries, new Date(d.now()).toISOString());

  const latency: LatencyFile = {
    format: 'airlock-latency/1',
    run_id: o.id,
    started,
    finished: new Date(d.now()).toISOString(),
    node: { mixnet: pb.node, direct: pc.node },
    settings: {
      want,
      cap,
      timeout_ms: TIMEOUT_MS,
      pause_ms: PAUSE_MS,
      fast_fail_pause_ms: FAST_FAIL_PAUSE_MS,
      pacing: `${PAUSE_MS} ms between attempts, ${FAST_FAIL_PAUSE_MS / 1000} s after an attempt that failed in under 2 s (exit refuses at once while its tunnel is rebuilt; the box cannot see exit's state)`,
      connections:
        "HTTP flows reuse their connection between samples (Node's fetch keep-alive), as an agent's client would; the MCP flow keeps one server process; the DNS flow asks a fresh random name each time",
      direct_path: 'the same image and program in the control container on an ordinary Docker network (Docker Desktop on macOS), not tunnelled',
    },
    tunnel_setup: o.tunnelSetup ?? null,
    exit_codes: { mixnet: box.code, direct: ctl.code },
    flows: flowResults(pb, pc, want, cap),
    outer_destinations: box.outer,
    seq_from: box.since + 1,
    seq_to: box.flows.reduce((m, l) => Math.max(m, l.seq), box.since),
    code_commit: git.commit,
    code_dirty: git.dirty,
  };
  // The direct address in memory scrubs both files; it is never written.
  const scrub = scrubber(box.flows, box.outer, direct ? [direct] : []);
  if (sourceip.mixnet && sourceip.differ) scrub.allow.add(sourceip.mixnet);
  const lText = sanitize(JSON.stringify(latency, null, 2), scrub);
  const sText = sanitize(JSON.stringify(sourceip, null, 2), scrub);
  writeFileSync(join(dir, 'latency.json'), `${lText}\n`);
  writeFileSync(join(dir, 'sourceip.json'), `${sText}\n`);
  return { latency: JSON.parse(lText) as LatencyFile, sourceip: JSON.parse(sText) as SourceIpFile };
}

/** The echo service asked directly from this machine; the answer stays in memory. */
export async function hostEcho(service: string): Promise<string | null> {
  const r = await fetch(service, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  const ip = addressesIn((await r.text()).trim())[0];
  return ip ?? null;
}
