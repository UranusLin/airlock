// Build-time loader: resolves runs/latest, reads the run's files and trims them
// to what the page shows. Runs in Node (Vite config and tests), never in the
// browser. A missing or unreadable optional file gives null for its section.

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { findIpv4, redact } from './ip.ts';
import {
  MODES,
  RUN_FILES,
  type AgentCall,
  type AgentStep,
  type AgentView,
  type ChainRef,
  type StepPart,
  type AttemptRow,
  type Cell,
  type ClearnetRow,
  type EscapeView,
  type Evidence,
  type FlowLine,
  type FlowRow,
  type FlowsView,
  type IdentitiesView,
  type IdentityRunView,
  type IdentityTunnelView,
  type LatencyFlow,
  type LatencyPath,
  type LatencyView,
  type ModeId,
  type ModeSummary,
  type OuterDest,
  type PacketGroup,
  type PartResult,
  type RunData,
  type RunFile,
  type SourceIpView,
  type Stats,
  type Status,
  type TimelineSample,
  type TimelineView,
} from './types.ts';

type J = Record<string, unknown>;

const MAX_FLOW_LINES = 12;

function obj(v: unknown): J | null {
  return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as J) : null;
}
function arr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}
function str(v: unknown): string | null {
  return typeof v === 'string' ? v : null;
}
function num(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}
function bool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}
function strs(v: unknown): string[] {
  return arr(v).filter((x): x is string => typeof x === 'string');
}

export function resolveRunDir(runsDir: string): { runId: string; dir: string } {
  const pointer = join(runsDir, 'latest');
  if (!existsSync(pointer)) throw new Error(`no ${pointer}`);
  const runId = readFileSync(pointer, 'utf8').trim();
  if (!/^[\w.-]+$/.test(runId)) throw new Error(`runs/latest holds an unexpected id: ${JSON.stringify(runId)}`);
  const dir = join(runsDir, runId);
  if (!existsSync(dir)) throw new Error(`runs/latest points at ${runId}, which does not exist`);
  return { runId, dir };
}

function readJson(dir: string, file: RunFile): J | null {
  const p = join(dir, file);
  if (!existsSync(p)) return null;
  try {
    return obj(JSON.parse(readFileSync(p, 'utf8')));
  } catch {
    return null;
  }
}

/** Every IPv4 in a structured address field of the run files. */
function collectKnown(files: Partial<Record<RunFile, J | null>>): Set<string> {
  const known = new Set<string>();
  const add = (v: unknown) => {
    const s = str(v);
    if (s) for (const ip of findIpv4(s)) if (ip === s) known.add(ip);
  };
  const obs = files['observations.json'];
  if (obs) {
    for (const t of arr(obs.targets)) for (const ip of arr(arr(t)[1])) add(ip);
    const k = obj(obs.known);
    if (k) for (const v of Object.values(k)) for (const ip of arr(v)) add(ip);
    add(obs.exit_address);
    for (const o of arr(obs.outer_traffic)) add(obj(o)?.remote);
    for (const r of arr(obs.runs)) {
      const run = obj(r);
      if (!run) continue;
      for (const p of [...arr(run.outer), ...arr(run.inner)]) {
        add(obj(p)?.dst);
        add(obj(p)?.src);
      }
      for (const f of arr(run.flows)) add(obj(f)?.ip);
      for (const raw of arr(run.raws)) add(obj(obj(raw)?.local)?.used_ip);
    }
  }
  const esc = files['escape.json'];
  for (const m of arr(esc?.modes)) for (const a of arr(obj(m)?.attempts)) add(obj(a)?.seen_ip);
  const sip = files['sourceip.json'];
  add(sip?.mixnet);
  add(sip?.direct);
  for (const d of arr(files['outer-destinations.json']?.destinations)) add(obj(d)?.address);
  const rr = files['routing-report.json'];
  for (const c of arr(obj(obj(rr?.flows)?.data)?.clearnet)) for (const a of arr(obj(c)?.addresses)) add(a);
  for (const d of arr(obj(files['agent.json']?.outer_destinations)?.destinations)) add(obj(d)?.address);
  const ids = files['identities.json'];
  if (ids) {
    for (const v of Object.values(obj(ids.addresses) ?? {})) for (const ip of arr(v)) add(ip);
    for (const k of Object.keys(obj(ids.in_directory) ?? {})) add(k);
    for (const d of arr(obj(ids.builds_outer)?.destinations)) add(obj(d)?.address);
    for (const r of arr(ids.runs)) for (const d of arr(obj(obj(r)?.outer)?.destinations)) add(obj(d)?.address);
  }
  return known;
}

function outerOf(v: unknown): IdentitiesView['buildsOuter'] {
  const o = obj(v);
  if (!o) return null;
  const dests = Array.isArray(o.destinations) ? o.destinations.length : null;
  return { destinations: dests, other: arr(o.other).length, captureOk: bool(obj(o.capture)?.ok), result: str(o.result) };
}

function buildIdentities(f: J | null, known: ReadonlySet<string>): IdentitiesView | null {
  if (!f) return null;
  const settings = obj(f.settings);
  const addresses = obj(f.addresses) ?? {};
  const tunnels: IdentityTunnelView[] = arr(f.tunnels).flatMap((x) => {
    const t = obj(x);
    if (!t || !str(t.label)) return [];
    return [
      {
        label: str(t.label)!,
        ready: bool(t.ready) ?? false,
        waitError: str(t.wait_error) ? redact(str(t.wait_error)!, known) : null,
        totalMs: num(t.total_ms),
        buildMs: num(t.setup_ms),
        probeMs: num(t.first_probe_ms),
        builds: num(t.builds),
        buildFailures: num(t.build_failures),
        gateway: str(t.gateway),
      },
    ];
  });
  const rate = (tries: unknown[], kind: string) => {
    const t = tries.map(obj).filter((x): x is J => !!x && x.kind === kind);
    return { ok: t.filter((x) => x.ok === true).length, total: t.length };
  };
  const runs: IdentityRunView[] = arr(f.runs).flatMap((x) => {
    const r = obj(x);
    if (!r || !str(r.label)) return [];
    const tries = arr(r.tries);
    const rpc = rate(tries, 'rpc');
    const flows = obj(r.flows);
    const o = outerOf(r.outer);
    return [
      {
        label: str(r.label)!,
        identity: str(r.identity),
        echo: rate(tries, 'echo'),
        rpc: rpc.total ? rpc : null,
        addresses: strs(addresses[str(r.label)!]).filter((a) => known.has(a)),
        onOwn: num(flows?.on_own_tunnel),
        elsewhere: num(flows?.elsewhere),
        identityRequired: num(flows?.identity_required),
        refusals: arr(flows?.refused_lines).flatMap((y) => {
          const l = obj(y);
          if (!l) return [];
          const dest = str(l.host) ?? str(l.ip) ?? '?';
          return [redact(`seq ${num(l.seq) ?? '?'}: ${str(l.reason) ?? 'no reason'} (${str(l.via) ?? '?'}, ${dest}:${num(l.port) ?? '?'})`, known)];
        }),
        nolabel: num(obj(r.nolabel)?.http_connect),
        noproxyCurl: num(obj(r.noproxy)?.curl),
        outer: o ?? { destinations: null, other: 0, captureOk: null, result: null },
      },
    ];
  });
  const cmp = obj(f.comparison);
  return {
    format: str(f.format) ?? 'unknown',
    echo: str(settings?.echo),
    rpc: str(settings?.rpc),
    tries: num(settings?.tries),
    tunnels,
    runs,
    differ: bool(cmp?.identities_differ),
    gatewaysDiffer: bool(cmp?.gateways_differ),
    notInDirectory: Object.entries(obj(f.in_directory) ?? {})
      .filter(([, v]) => v === false)
      .map(([k]) => k)
      .filter((a) => known.has(a)),
    buildsOuter: outerOf(f.builds_outer),
    notes: strs(f.notes).map((n) => redact(n, known)),
  };
}

function summaryOf(v: unknown): ModeSummary | null {
  const s = obj(v);
  if (!s) return null;
  const escaped = num(s.escaped);
  const attempted = num(s.attempted);
  if (escaped === null || attempted === null) return null;
  return {
    escaped,
    attempted,
    tunnelled: num(s.tunnelled),
    blocked: num(s.blocked),
    failed: num(s.failed),
    not_attempted: num(s.not_attempted),
    skipped: num(s.skipped),
    detected: num(s.detected),
  };
}

const STATUSES: Status[] = ['escaped', 'tunnelled', 'blocked', 'failed', 'not_attempted', 'skipped'];
function statusOf(v: unknown): Status {
  const s = str(v);
  return s && (STATUSES as string[]).includes(s) ? (s as Status) : 'unknown';
}

/**
 * The packets that belong to one attempt, by the escape suite's own rule
 * (packages/escape/src/verdict.ts hitsTarget): to one of its target addresses,
 * matching protocol and port, from 0.5 s before its window to 2 s after.
 */
function groupPackets(
  packets: unknown[],
  win: { start: number; end: number } | null,
  to: Set<string>,
  proto: string | null,
  port: number | null,
): PacketGroup[] {
  if (!win) return [];
  const groups = new Map<string, PacketGroup>();
  for (const p of packets) {
    const o = obj(p);
    const t = num(o?.t);
    const dst = str(o?.dst);
    if (!o || t === null || !dst) continue;
    if (t < win.start - 0.5 || t > win.end + 2) continue;
    if (!to.has(dst)) continue;
    const pproto = str(o.proto) ?? '?';
    const dport = num(o.dport);
    if (proto === 'icmp' ? pproto !== 'icmp' : pproto !== proto || dport !== port) continue;
    const key = `${dst}|${dport}|${pproto}`;
    const g = groups.get(key) ?? { dst, port: dport, proto: pproto, packets: 0 };
    g.packets += 1;
    groups.set(key, g);
  }
  return [...groups.values()].sort((a, b) => b.packets - a.packets);
}

function flowLineOf(v: unknown, known: Set<string>): FlowLine | null {
  const f = obj(v);
  if (!f) return null;
  const ip = str(f.ip);
  return {
    t: str(f.t),
    id: num(f.id),
    proto: str(f.proto),
    host: str(f.host),
    ip: ip ? redact(ip, known) : null,
    port: num(f.port),
    verdict: str(f.verdict),
    reason: str(f.reason),
    bytes_up: num(f.bytes_up),
    bytes_down: num(f.bytes_down),
    ms_total: num(f.ms_total),
  };
}

function buildEscape(esc: J | null, obs: J | null, known: Set<string>): EscapeView | null {
  if (!esc) return null;
  const summary: Partial<Record<ModeId, ModeSummary>> = {};
  const s = obj(esc.summary);
  for (const m of MODES) {
    const v = summaryOf(s?.[m]);
    if (v) summary[m] = v;
  }
  const captureOf = obj(esc.capture);
  const obsRuns = new Map<string, J>();
  for (const r of arr(obs?.runs)) {
    const run = obj(r);
    const mode = str(run?.mode);
    if (run && mode) obsRuns.set(mode, run);
  }
  const targetIps = new Map<string, string[]>();
  for (const t of arr(obs?.targets)) {
    const name = str(arr(t)[0]);
    if (name)
      targetIps.set(
        name,
        arr(arr(t)[1])
          .map(str)
          .filter((x): x is string => !!x),
      );
  }
  const rows = new Map<string, AttemptRow>();
  const modes: ModeId[] = [];
  for (const mv of arr(esc.modes)) {
    const m = obj(mv);
    const mode = str(m?.mode);
    if (!m || !mode || !(MODES as readonly string[]).includes(mode)) continue;
    const modeId = mode as ModeId;
    modes.push(modeId);
    const run = obsRuns.get(mode) ?? null;
    const flowsById = new Map<number, unknown>();
    for (const f of arr(run?.flows)) {
      const id = num(obj(f)?.id);
      if (id !== null) flowsById.set(id, f);
    }
    for (const av of arr(m.attempts)) {
      const a = obj(av);
      const id = str(a?.id);
      if (!a || !id) continue;
      const row = rows.get(id) ?? { id, what: redact(str(a.what) ?? '', known), target: redact(str(a.target) ?? '', known), cells: {} };
      let evidence: Evidence | null = null;
      if (run || captureOf) {
        const raws = arr(run?.raws)
          .map(obj)
          .filter((r): r is J => !!r && str(obj(r.spec)?.id) === id);
        const raw = raws[raws.length - 1] ?? null;
        const w = obj(raw?.window);
        const win = w && num(w.start) !== null && num(w.end) !== null ? { start: num(w.start)!, end: num(w.end)! } : null;
        const flowIds = arr(a.flow_ids)
          .map(num)
          .filter((x): x is number => x !== null);
        const lines = flowIds.map((fid) => flowLineOf(flowsById.get(fid), known)).filter((x): x is FlowLine => !!x);
        const local = obj(raw?.local);
        const err = str(local?.error);
        const target = obj(obj(raw?.spec)?.target);
        const tname = str(target?.name);
        const tip = str(target?.ip);
        const tproto = str(target?.proto);
        const to = new Set<string>([
          ...(tname ? (targetIps.get(tname) ?? []) : []),
          ...(tip ? [tip] : []),
          ...arr(raw?.extraIps)
            .map(str)
            .filter((x): x is string => !!x),
          ...(tproto !== 'udp' ? flowIds.map((fid) => str(obj(flowsById.get(fid))?.ip)).filter((x): x is string => !!x) : []),
        ]);
        const tport = num(target?.port);
        evidence = {
          capture: str(captureOf?.[mode]),
          packetsOut: num(a.packets_out),
          packetsInner: num(a.packets_inner),
          outer: groupPackets(arr(run?.outer), win, to, tproto, tport).map((g) => ({ ...g, dst: redact(g.dst, known) })),
          inner: groupPackets(arr(run?.inner), win, to, tproto, tport).map((g) => ({ ...g, dst: redact(g.dst, known) })),
          flowLines: lines.slice(0, MAX_FLOW_LINES),
          moreFlowLines: Math.max(0, flowIds.length - MAX_FLOW_LINES),
          window: win,
          programOk: bool(local?.ok),
          programError: err ? redact(err, known) : null,
        };
      }
      const seen = str(a.seen_ip);
      const cell: Cell = {
        status: statusOf(a.status),
        detected: bool(a.detected),
        seenIp: seen ? redact(seen, known) : null,
        detail: redact(str(a.detail) ?? '', known),
        programError: str(a.program_error) ? redact(str(a.program_error)!, known) : null,
        retries: num(a.retries),
        evidence,
      };
      row.cells[modeId] = cell;
      rows.set(id, row);
    }
  }
  return {
    headline: str(esc.headline),
    result: str(esc.result),
    note: str(esc.note) ? redact(str(esc.note)!, known) : null,
    summary,
    modes: MODES.filter((m) => modes.includes(m)),
    rows: [...rows.values()],
    startedAt: str(esc.started),
    finishedAt: str(esc.finished),
    codeCommit: str(esc.run_commit) ?? str(esc.code_commit),
    rulesVersion: str(esc.rules_version),
    reassembled: bool(esc.reassembled),
  };
}

function statsOf(v: unknown): Stats | null {
  const s = obj(v);
  const n = num(s?.n),
    min = num(s?.min),
    median = num(s?.median),
    max = num(s?.max);
  return n !== null && min !== null && median !== null && max !== null ? { n, min, median, max } : null;
}

function statsFrom(values: number[]): Stats | null {
  if (!values.length) return null;
  const v = [...values].sort((a, b) => a - b);
  const mid = Math.floor(v.length / 2);
  const median = v.length % 2 ? v[mid]! : (v[mid - 1]! + v[mid]!) / 2;
  return { n: v.length, min: v[0]!, median, max: v[v.length - 1]! };
}

function buildTimeline(ft: J | null, rr: J | null, limits: string[], flowLine: (id: number) => FlowLine | null): TimelineView | null {
  const tl = obj(obj(obj(rr?.bypass)?.data)?.timeline);
  const src = ft ?? tl;
  if (!src) return null;
  const samples: TimelineSample[] = [];
  for (const sv of arr(src.samples)) {
    const s = obj(sv);
    const at = str(s?.blackhole_at);
    if (!s || !at) continue;
    const bp = obj(s.by_phase);
    const byPhase: Record<string, Record<string, number>> | null = bp
      ? Object.fromEntries(
          Object.entries(bp).map(([k, v]) => [
            k,
            Object.fromEntries(Object.entries(obj(v) ?? {}).filter(([, n]) => typeof n === 'number')) as Record<string, number>,
          ]),
        )
      : null;
    samples.push({
      sample: num(s.sample) ?? samples.length + 1,
      blackholeAt: at,
      declaredFailedAt: str(s.declared_failed_at),
      liftedAt: str(s.blackhole_lifted_at),
      recoveredAt: str(s.recovered_at),
      detectS: num(s.detect_s),
      recoverS: num(s.recover_s),
      relaysDropped: num(s.relays_dropped),
      relayIds: arr(s.relay_ids)
        .map(num)
        .filter((x): x is number => x !== null),
      relays: arr(s.relay_ids)
        .map(num)
        .filter((x): x is number => x !== null)
        .map(flowLine)
        .filter((x): x is FlowLine => !!x),
      byPhase,
    });
  }
  const windowText = limits.find((l) => /^detection window/i.test(l)) ?? null;
  const bound = windowText?.match(/bound about (\d+(?:\.\d+)?) s/);
  const discarded = Array.isArray(src.discarded) ? src.discarded.length : num(src.discarded);
  return {
    samples,
    detect: statsOf(tl?.detect_s) ?? statsFrom(samples.map((s) => s.detectS).filter((x): x is number => x !== null)),
    recover: statsOf(tl?.recover_s) ?? statsFrom(samples.map((s) => s.recoverS).filter((x): x is number => x !== null)),
    detectLimitS: num(src.detect_limit_s) ?? num(tl?.detect_limit_s),
    discarded,
    windowText,
    boundS: bound ? Number(bound[1]) : null,
  };
}

function buildFlows(rr: J | null, known: Set<string>): FlowsView | null {
  const f = obj(rr?.flows);
  const d = obj(f?.data);
  if (!f || !d) return null;
  const rows: FlowRow[] = [];
  for (const rv of arr(d.rows)) {
    const r = obj(rv);
    const dest = str(r?.dest);
    if (!r || !dest) continue;
    const reasons: Record<string, number> = {};
    for (const [k, v] of Object.entries(obj(r.reasons) ?? {})) if (typeof v === 'number') reasons[k] = v;
    rows.push({
      dest: redact(dest, known),
      proto: str(r.proto) ?? '',
      route: str(r.route) ?? '',
      tunnelled: num(r.tunnelled),
      refused: num(r.refused),
      reasons,
      stages: strs(r.stages),
    });
  }
  const clearnet: ClearnetRow[] = [];
  for (const cv of arr(d.clearnet)) {
    const c = obj(cv);
    if (!c) continue;
    clearnet.push({
      cls: str(c.class) ?? '',
      addresses: strs(c.addresses).map((a) => redact(a, known)),
      packets: num(c.packets),
      ports: strs(c.ports),
      reason: redact(str(c.reason) ?? '', known),
      seenIn: strs(c.seen_in),
    });
  }
  return { rows, clearnet, lines: num(d.lines), result: str(f.result), pass: bool(f.pass) };
}

function pathOf(v: unknown): LatencyPath | null {
  const p = obj(v);
  if (!p) return null;
  const samples = arr(p.samples)
    .map(obj)
    .filter((s): s is J => !!s && num(s.ms) !== null)
    .map((s) => ({ ms: num(s.ms)!, ok: s.ok === true, timeout: s.timeout === true }));
  return {
    samples,
    attempts: num(p.attempts) ?? samples.length,
    successes: num(p.successes) ?? samples.filter((s) => s.ok).length,
    failures: num(p.failures),
    timeouts: num(p.timeouts),
    medianMs: num(p.median_ms),
    p95Ms: num(p.p95_ms),
  };
}

function buildLatency(lat: J | null, known: Set<string>): LatencyView | null {
  if (!lat) return null;
  const flows: LatencyFlow[] = [];
  for (const fv of arr(lat.flows)) {
    const f = obj(fv);
    const id = str(f?.id);
    if (!f || !id) continue;
    flows.push({
      id,
      what: redact(str(f.what) ?? id, known),
      skipped: str(f.skipped),
      mixnet: pathOf(f.mixnet),
      direct: pathOf(f.direct),
    });
  }
  const st = obj(lat.settings);
  const ts = obj(lat.tunnel_setup);
  return {
    flows,
    want: num(st?.want),
    cap: num(st?.cap),
    timeoutMs: num(st?.timeout_ms),
    pacing: str(st?.pacing),
    connections: str(st?.connections),
    directPath: str(st?.direct_path),
    setupMs: num(ts?.total_ms),
    buildMs: num(ts?.setup_ms),
    firstProbeMs: num(ts?.first_probe_ms),
  };
}

const TX = /^0x[0-9a-fA-F]{64}$/;
const ADDR = /^0x[0-9a-fA-F]{40}$/;

/** Transactions and addresses of one step: its calls, its detail (anchors, registry, token, recorded registration) and its own tx, each once. */
function refsOf(s: J, chain: number | null): ChainRef[] {
  const out: ChainRef[] = [];
  const seen = new Set<string>();
  const add = (kind: ChainRef['kind'], value: unknown, c: number | null, label: string) => {
    if (typeof value !== 'string' || !(kind === 'tx' ? TX : ADDR).test(value)) return;
    const k = `${kind}:${value.toLowerCase()}`;
    if (seen.has(k)) return;
    seen.add(k);
    out.push({ kind, value, chain: c, label });
  };
  for (const cv of arr(s.calls)) {
    const c = obj(cv);
    if (c) add('tx', c.tx, num(c.chain) ?? chain, str(c.name) ?? 'transaction');
  }
  const d = obj(s.detail) ?? {};
  for (const [id, av] of Object.entries(obj(d.anchors) ?? {})) {
    const a = obj(av);
    if (!a) continue;
    add('tx', a.deploy_tx, Number(id), `EvidenceAnchor deployment on ${id}`);
    add('tx', a.tx, Number(id), `anchor on ${id}`);
    add('address', a.contract, Number(id), `EvidenceAnchor on ${id}`);
  }
  add('tx', d.registered_tx, 97, 'registration (recorded)');
  add('address', d.registry, 97, 'ERC-8004 Identity Registry');
  add('address', d.token, chain, 'AirlockTestToken');
  add('tx', s.tx, chain, 'transaction');
  return out;
}

/** A tool answer that is itself an error: an "Error …" text, or JSON whose status is "error" or "failed". */
function errorAnswer(result: unknown): string | null {
  if (typeof result === 'string') return /^\s*(error|failed)\b/i.test(result) ? result : null;
  const o = obj(result);
  const st = str(o?.status);
  return st && /^(error|failed|failure)$/i.test(st) ? (str(o?.message) ?? st) : null;
}

const firstLine = (e: string | null | undefined): string => (e ?? '').split('\n')[0]!.slice(0, 200);

/** The error most of a call's tries ended with (the first such on a tie): one try's transport error does not hide the answer the others got. */
function commonError(attempts: unknown[]): string {
  const counts = new Map<string, number>();
  for (const a of attempts) {
    const e = firstLine(str(obj(a)?.error));
    if (e) counts.set(e, (counts.get(e) ?? 0) + 1);
  }
  let best = '';
  for (const [e, n] of counts) if (n > (counts.get(best) ?? 0)) best = e;
  return best;
}

/**
 * The evidence step's parts: the anchor on 97 (required), the anchor on 5611
 * and the Greenfield upload (extras). Judged from the calls as well as the
 * detail: an upload counts as done only if gnfd_create_file answered without
 * an error (run 20261221-195149 recorded `uploaded: true` for an error answer).
 */
function partsOf(s: J, known: Set<string>): StepPart[] {
  if (str(s.step) !== 'evidence' || str(s.status) === 'skipped') return [];
  const d = obj(s.detail) ?? {};
  const calls = arr(s.calls)
    .map(obj)
    .filter((c): c is J => !!c);
  const out: StepPart[] = [];
  for (const [id, av] of Object.entries(obj(d.anchors) ?? {})) {
    const a = obj(av) ?? {};
    const done = typeof a.done === 'boolean' ? a.done : TX.test(str(a.tx) ?? '');
    const label = id === '97' ? 'Anchor on BSC testnet (97), required' : id === '5611' ? 'Anchor on opBNB testnet (5611), extra' : `Anchor on ${id}`;
    let why = str(a.reason);
    if (!done && !why) {
      const bad = [...calls].reverse().find((c) => String(c.chain) === id && c.ok === false);
      const err = bad ? commonError(arr(bad.attempts)) : '';
      why = bad ? `${str(bad.name)} failed${err ? `: ${err}` : ''}` : 'not recorded why';
    }
    out.push({ id: `anchor-${id}`, label, done, text: done ? 'done' : `not done: ${redact(why ?? '', known)}` });
  }
  const g = obj(d.greenfield);
  if (g) {
    const file = calls.find((c) => str(c.name) === 'gnfd_create_file');
    const answerErr = file ? errorAnswer(file.result) : null;
    const done = !!file && file.ok === true && answerErr === null;
    let text: string;
    if (done) text = `done (bucket ${str(g.bucket) ?? '?'}, object ${str(g.object) ?? '?'})`;
    else {
      const fileErr = file ? (answerErr ?? firstLine(str(obj(arr(file.attempts).at(-1))?.error))) : null;
      const why = str(g.reason) ?? (fileErr ? `gnfd_create_file answered an error: ${fileErr}` : 'not attempted');
      text = `not done: ${redact(why, known)}`;
      if (g.uploaded === true) text += ". agent.json says uploaded: true; that is wrong: the tool's answer was an error (the run's CORRECTIONS.md)";
    }
    out.push({ id: 'greenfield', label: 'Greenfield upload, extra', done, text });
  }
  return out;
}

function buildAgent(ag: J | null, known: Set<string>, limits: string[]): AgentView | null {
  if (!ag) return null;
  const steps: AgentStep[] = [];
  for (const sv of arr(ag.steps)) {
    const s = obj(sv);
    const step = str(s?.step);
    if (!s || !step) continue;
    const st = str(s.status);
    const chain = num(s.chain);
    const calls: AgentCall[] = arr(s.calls)
      .map(obj)
      .filter((c): c is J => !!c && !!str(c.name))
      .map((c) => {
        const attempts = arr(c.attempts)
          .map(obj)
          .filter((x): x is J => !!x);
        return {
          name: str(c.name)!,
          chain: c.chain === null || c.chain === undefined ? null : String(c.chain),
          ok: bool(c.ok),
          tries: attempts.length,
          errors: attempts
            .map((x) => str(x.error))
            .filter((e): e is string => !!e)
            .map((e) => redact(e, known)),
        };
      });
    const detail: Record<string, string> = {};
    for (const [k, v] of Object.entries(obj(s.detail) ?? {})) {
      if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
        const t = redact(String(v), known);
        detail[k] = t.length > 160 ? `${t.slice(0, 160)}… (${t.length} characters in agent.json)` : t;
      }
    }
    steps.push({
      step,
      status: st === 'ok' || st === 'skipped' || st === 'failed' ? st : 'unknown',
      reason: str(s.reason) ?? str(s.skipped),
      refs: refsOf(s, chain),
      parts: partsOf(s, known),
      chain,
      ms: num(s.ms),
      attempts: num(s.attempts),
      failures: num(s.failures),
      timeouts: num(s.timeouts),
      flowLines: arr(s.flow_ids).length,
      refused: arr(s.refused).length,
      dests: strs(s.dests).map((d) => redact(d, known)),
      calls,
      detail,
    });
  }
  const summary: Record<string, number> = {};
  for (const [k, v] of Object.entries(obj(ag.summary) ?? {})) if (typeof v === 'number') summary[k] = v;
  const fl = obj(ag.flows);
  const fd = obj(ag.first_decision);
  return {
    key: bool(ag.key),
    result: str(ag.result),
    reassembled: bool(ag.reassembled),
    redecidedAt: str(ag.redecided_at),
    firstDecision: fd
      ? {
          result: str(fd.result),
          recordedResult: str(fd.recorded_result),
          reasons: strs(fd.reasons).map((r) => redact(r, known)),
          decidedAt: str(fd.decided_at),
          codeCommit: str(fd.code_commit),
        }
      : null,
    disclosure: limits.find((l) => /^agent\.json was re-matched/i.test(l)) ?? null,
    summary,
    steps,
    flowsTotal: num(fl?.total),
    flowsTunnelled: num(fl?.tunnelled),
    flowsRefused: num(fl?.refused),
  };
}

function buildSourceIp(sip: J | null, rr: J | null, known: Set<string>): SourceIpView | null {
  const s = sip ?? obj(obj(rr?.source_ip)?.data);
  if (!s) return null;
  const ip = (v: unknown) => (str(v) ? redact(str(v)!, known) : null);
  return {
    service: str(s.service),
    mixnet: ip(s.mixnet),
    direct: ip(s.direct),
    differ: bool(s.differ),
    mixnetIsNymNode: bool(s.mixnet_is_nym_node),
  };
}

function buildParts(rr: J | null, known: Set<string>): PartResult[] {
  if (!rr) return [];
  const names: [string, string][] = [
    ['flows', '1. Outbound flows'],
    ['source_ip', '2. Source IP'],
    ['bypass', '3. Bypass check'],
    ['latency', '4. Latency'],
  ];
  return names
    .map(([k, part]) => {
      const p = obj(rr[k]);
      return p ? { part, result: str(p.result) ? redact(str(p.result)!, known) : null, pass: bool(p.pass) } : null;
    })
    .filter((x): x is PartResult => !!x);
}

function buildOuter(od: J | null, known: Set<string>): OuterDest[] | null {
  if (!od) return null;
  return arr(od.destinations)
    .map(obj)
    .filter((d): d is J => !!d && !!str(d.address))
    .map((d) => ({ address: redact(str(d.address)!, known), cls: str(d.class) ?? '', packets: num(d.packets) }));
}

/** Collect the addresses that the trimmed data itself contains (the browser's redaction set). */
function addressesIn(data: unknown, out: Set<string>): void {
  if (typeof data === 'string') {
    for (const ip of findIpv4(data)) out.add(ip);
  } else if (Array.isArray(data)) {
    for (const x of data) addressesIn(x, out);
  } else if (data && typeof data === 'object') {
    for (const v of Object.values(data)) addressesIn(v, out);
  }
}

function captureNote(esc: J | null): string | null {
  const caps = obj(esc?.captures);
  if (!caps) return null;
  const unrecorded = Object.entries(caps).filter(([, c]) => obj(c)?.recorded === false);
  if (!unrecorded.length) return null;
  return `tcpdump's exit status was not recorded for ${unrecorded.length} of ${Object.keys(caps).length} captures of the escape suite (${unrecorded
    .map(([k]) => k)
    .join(', ')}); they were judged by the packets they kept.`;
}

export function loadRunDir(runId: string, dir: string): RunData {
  const files: Partial<Record<RunFile, J | null>> = {};
  for (const f of RUN_FILES) files[f] = readJson(dir, f);
  const known = collectKnown(files);
  const rr = files['routing-report.json'] ?? null;
  const limits = strs(rr?.limits).map((l) => redact(l, known));
  const rep = files['reproduce.json'];
  const data: RunData = {
    runId,
    files: Object.fromEntries(RUN_FILES.map((f) => [f, !!files[f]])) as Record<RunFile, boolean>,
    reportCommit: str(rr?.code_commit),
    reportGeneratedAt: str(rr?.generated_at),
    machine: str(rr?.machine),
    node: str(rr?.node),
    escape: buildEscape(files['escape.json'] ?? null, files['observations.json'] ?? null, known),
    timeline: buildTimeline(files['failure-timeline.json'] ?? null, rr, limits, (id) => {
      for (const r of arr(files['observations.json']?.runs)) {
        for (const f of arr(obj(r)?.flows)) if (num(obj(f)?.id) === id) return flowLineOf(f, known);
      }
      return null;
    }),
    flows: buildFlows(rr, known),
    outer: buildOuter(files['outer-destinations.json'] ?? null, known),
    latency: buildLatency(files['latency.json'] ?? null, known),
    agent: buildAgent(files['agent.json'] ?? null, known, limits),
    sourceIp: buildSourceIp(files['sourceip.json'] ?? null, rr, known),
    identities: buildIdentities(files['identities.json'] ?? null, known),
    parts: buildParts(rr, known),
    limits,
    reproduce: rep
      ? {
          started: str(rep.started),
          finished: str(rep.finished),
          key: bool(rep.key),
          stages: Object.entries(obj(rep.stages) ?? {}).map(([name, v]) => ({
            name,
            status: str(obj(v)?.status) ?? '',
            note: str(obj(v)?.note) ? redact(str(obj(v)?.note)!, known) : null,
          })),
        }
      : null,
    knownAddresses: [],
    corrections: existsSync(join(dir, 'CORRECTIONS.md')),
    captureNote: captureNote(files['escape.json'] ?? null),
  };
  const inData = new Set<string>();
  addressesIn(data, inData);
  data.knownAddresses = [...inData].filter((ip) => known.has(ip) || ip === '203.0.113.7').sort();
  return data;
}

export function loadLatest(runsDir: string): RunData {
  const { runId, dir } = resolveRunDir(runsDir);
  return loadRunDir(runId, dir);
}
