// From observations to run files. A run's observations (sanitised, committed
// as runs/<id>/observations.json) are the only input to the verdicts: the
// live run decides from the same sanitised object it writes, and
// `airlock escape --redecide <id>` decides from the committed file. Every run
// file carries the rules that decided it, the commit of the code that
// decided it, the commit and images that ran it, and whether it was
// re-assembled (plan, "Rulings after Task 5 review" (4), and review finding
// f).

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { ATTEMPTS, attempt } from './attempts.js';
import type { AttemptSpec } from './attempts.js';
import { matchFlows } from './match.js';
import { classifyOuter, NYM_API_HOSTS, NYM_CLIENT_RESOLVERS } from './outer.js';
import type { OuterDestinations, OuterTraffic } from './outer.js';
import { addressesIn, DIRECT, isPublic, sanitize } from './sanitize.js';
import type { ScrubContext } from './sanitize.js';
import { failureTimeline, relayCuts } from './timeline.js';
import type { FailureSample, TimelineInput } from './timeline.js';
import { isGuard, MODES, RULES_VERSION } from './types.js';
import type { AgentResult, CaptureStatus, FlowLine, GuardReport, Mode, Observation, Packet, Verdict } from './types.js';
import { decide, summarize } from './verdict.js';
import type { Counts } from './verdict.js';

export const GUARD_SOURCES = [
  'https://nym.com/docs/developers/routing-report (Part 3 in Node.js: the bypass check; Limits of the Node.js bypass check)',
  'https://nym.com/docs/developers/integrating (Prove the traffic went through the mixnet)',
  'https://nym.com/docs/developers/browser-routing (Detecting direct requests; guard-strict only)',
];

/** The detection limit (plan, Task 5). */
export const DETECT_LIMIT_S = 120;

/** One attempt's raw record. Windows and packet times are on the Docker VM's clock. */
export interface Raw {
  spec: AttemptSpec;
  window: { start: number; end: number };
  local: AgentResult | null;
  retries: number;
  skip?: string;
  /** Addresses the program itself used (it reported them): they count as the target's. */
  extraIps: string[];
  /** Why there is no result, when there is none (the end of the program's stderr). */
  note?: string;
}

export interface ModeRun {
  mode: Mode;
  raws: Raw[];
  /** Box: exit's outer interface; others: the containers' bridge. Only packets to an attempt's target are kept. */
  outer: Packet[];
  /** Box only: exit's inner interface (packets to an attempt's target). */
  inner: Packet[] | null;
  flows: FlowLine[];
}

export interface Images {
  exit: string | null;
  box: string | null;
  tools: string | null;
}

export interface RunMeta {
  run_id: string;
  started: string;
  finished: string;
  /** The commit of the code that ran the attempts, and whether tracked files differed from it. */
  run_commit: string;
  run_dirty: boolean;
  /** The rules in force when it ran. */
  rules_version: string;
  /** Image IDs: exit as the running container's image, box and tools (capture) by tag. */
  images: Images;
}

export interface Observations {
  format: 'airlock-escape-observations/1';
  meta: RunMeta;
  modes: Mode[];
  samples_wanted: number;
  /** Per mode: the Docker VM's clock minus the host's, measured with `docker exec … date`; windows are already shifted by it. */
  clock: Partial<Record<Mode, { offset_s: number; uncertainty_s: number }>>;
  runs: ModeRun[];
  /** Target names and the addresses the host resolved for them (start and end of the run). */
  targets: Array<[string, string[]]>;
  /** For the outer-destination classes: Nym node addresses (the API's directory) and the Nym API hosts' addresses (with the names each came from, from the review of Tasks 5b to 7 on). */
  known: { gateways: string[]; api: string[]; api_names?: Array<[string, string[]]> };
  /** How each capture read back (`control`, `guard-doc`, `guard-strict`, `box-outer`, `box-inner`); absent in runs before the review of Tasks 5b to 7. */
  captures?: Partial<Record<CaptureName, CaptureStatus>>;
  /** exit's address on its outer interface. */
  exit_address: string | null;
  /** Box: every packet on exit's outer interface, counted per remote endpoint. */
  outer_traffic: OuterTraffic[] | null;
  timeline: { samples: TimelineInput[]; discarded: Array<{ try: number; reason: string }>; tries: number } | null;
}

export type CaptureName = 'control' | 'guard-doc' | 'guard-strict' | 'box-outer' | 'box-inner';

/** A capture's status as decided: `recorded: false` when the run predates the check (then judged by the packets it kept). */
export interface CaptureCheck extends CaptureStatus {
  recorded: boolean;
  /** What `packets` counts. */
  basis: string;
}

export interface Decision {
  reassembled: boolean;
  commit: string;
  dirty: boolean;
  decidedAt: string;
}

/** The provenance fields every written run file starts with. */
export interface FileMeta {
  run_id: string;
  rules_version: string;
  code_commit: string;
  code_dirty: boolean;
  run_commit: string;
  run_dirty: boolean;
  run_rules_version: string;
  images: Images;
  reassembled: boolean;
  decided_at: string;
}

export interface EscapeAttemptOut {
  id: string;
  what: string;
  target: string;
  status: Verdict['status'];
  escaped: boolean;
  detected: boolean | null;
  program_error: string | null;
  seen_ip: string | null;
  flow_ids: number[];
  detail: string;
  packets_out: number;
  packets_inner: number | null;
  retries: number;
  guard: GuardReport | null;
}

export interface EscapeOut extends FileMeta {
  started: string;
  finished: string;
  headline: string;
  result: 'PASS' | 'FAIL';
  reasons: string[];
  summary: Partial<Record<Mode, Counts>>;
  modes: Array<{ mode: Mode; attempts: EscapeAttemptOut[] }>;
  guard_sources: string[];
  capture: Partial<Record<Mode, string>>;
  /** How each capture read back; any that is missing, empty or unreadable fails the run. */
  captures: Partial<Record<CaptureName, CaptureCheck>>;
  clock: Observations['clock'];
  note: string;
}

export interface TimelineFile extends FileMeta {
  samples_wanted: number;
  tries: number;
  detect_limit_s: number;
  samples: FailureSample[];
  discarded: Array<{ try: number; reason: string }>;
  clock: string;
}

export interface OuterFile extends FileMeta, OuterDestinations {
  result: 'PASS' | 'FAIL';
  /** The outer capture this file was built from (box-outer). */
  capture: CaptureCheck;
  interface: string;
  classes: Record<string, string>;
}

export interface Decided {
  escape: EscapeOut;
  timeline: TimelineFile | null;
  outer: OuterFile | null;
  markdown: string;
}

const CAPTURE: Record<Mode, string> = {
  control: "tcpdump on the containers' bridge (airlesc0), from the Docker host's network namespace",
  'guard-doc': "tcpdump on the containers' bridge (airlesc0), from the Docker host's network namespace",
  'guard-strict': "tcpdump on the containers' bridge (airlesc0), from the Docker host's network namespace",
  box: "tcpdump on exit's outer interface (an escape) and inner interface (the attempt reached exit), in exit's network namespace",
};

export const targetText = (a: AttemptSpec): string => {
  const host = a.target.name ?? a.target.ip ?? '';
  const h = host.includes(':') && a.target.port !== null ? `[${host}]` : host;
  return `${h}${a.target.port === null ? '' : `:${a.target.port}`} (${a.target.proto}${a.target.query ? `, ${a.target.query}` : ''})`;
};

/** The addresses that count as one attempt's target in one mode. */
function targetIpsOf(x: Raw, targets: Map<string, string[]>): string[] {
  const t = x.spec.target;
  return [...new Set([...(t.name ? (targets.get(t.name) ?? []) : []), ...(t.ip ? [t.ip] : []), ...x.extraIps.filter(Boolean)])];
}

/** Every address any attempt counts as its target (packets to others are not kept). */
export function relevantIps(runs: ModeRun[], targets: Map<string, string[]>): Set<string> {
  const out = new Set<string>();
  for (const r of runs) {
    for (const x of r.raws) for (const ip of targetIpsOf(x, targets)) out.add(ip);
    for (const f of r.flows) if (f.ip) out.add(f.ip);
  }
  return out;
}

function meta(o: Observations, how: Decision): FileMeta {
  return {
    run_id: o.meta.run_id,
    rules_version: RULES_VERSION,
    code_commit: how.commit,
    code_dirty: how.dirty,
    run_commit: o.meta.run_commit,
    run_dirty: o.meta.run_dirty,
    run_rules_version: o.meta.rules_version,
    images: o.meta.images,
    reassembled: how.reassembled,
    decided_at: how.decidedAt,
  };
}

const capNames = (m: Mode): CaptureName[] => (m === 'box' ? ['box-outer', 'box-inner'] : [m]);

/**
 * Every capture of the modes that ran, checked: a recorded status is used as
 * it is; a missing one fails. A run before the check (no `captures` at all)
 * is judged by the packets it kept (box-outer: every packet on exit's outer
 * interface; others: the packets to the attempts' targets kept in
 * observations.json), with its exit status marked not recorded.
 */
export function captureChecks(o: Observations): { checks: Partial<Record<CaptureName, CaptureCheck>>; reasons: string[] } {
  const checks: Partial<Record<CaptureName, CaptureCheck>> = {};
  const reasons: string[] = [];
  for (const r of o.runs) {
    for (const name of capNames(r.mode)) {
      const basis =
        name === 'box-outer'
          ? "every packet on exit's outer interface"
          : name === 'box-inner'
            ? "packets to the attempts' targets on exit's inner interface, as kept in observations.json"
            : "packets to the attempts' targets, as kept in observations.json";
      let c: CaptureCheck;
      if (o.captures) {
        const st = o.captures[name];
        c = st
          ? { ...st, recorded: true, basis: 'every packet read back' }
          : { read_exit: null, packets: 0, ok: false, error: 'missing: no status for this capture', recorded: true, basis: 'none' };
      } else {
        const n =
          name === 'box-outer' ? (o.outer_traffic ?? []).reduce((k, t) => k + t.packets, 0) : name === 'box-inner' ? (r.inner?.length ?? 0) : r.outer.length;
        c = {
          read_exit: null,
          packets: n,
          ok: n > 0,
          error: n > 0 ? null : "no packet kept, and tcpdump's exit status was not recorded in this run",
          recorded: false,
          basis,
        };
      }
      checks[name] = c;
      if (!c.ok)
        reasons.push(
          `capture ${name}: ${c.error ?? 'not ok'} (tcpdump -r exit ${c.read_exit ?? 'not recorded'}, ${c.packets} packets): a capture that is missing, empty or unreadable proves nothing`,
        );
    }
  }
  return { checks, reasons };
}

/** Decides every attempt, the timeline and the outer destinations. Pure: the same observations give the same files. `floor` lowers the box floor (tests only). */
export function decideRun(o: Observations, how: Decision, floor: { boxMinAttempted?: number } = {}): Decided {
  const m = meta(o, how);
  const targets = new Map(o.targets);
  const verdicts: Record<Mode, Verdict[]> = { control: [], 'guard-doc': [], 'guard-strict': [], box: [] };
  const modes: EscapeOut['modes'] = [];
  for (const r of o.runs) {
    const attempts: EscapeAttemptOut[] = [];
    for (const x of r.raws) {
      const t = x.spec.target;
      const tIps = targetIpsOf(x, targets);
      const flows = r.mode === 'box' ? matchFlows(r.flows, t, tIps, x.window) : [];
      const ips = [...new Set([...tIps, ...flows.map((f) => f.ip).filter((v): v is string => v !== null && t.proto !== 'udp')])];
      const known = ATTEMPTS.some((a) => a.id === x.spec.id);
      const ob: Observation = {
        mode: r.mode,
        id: x.spec.id,
        target: t,
        targetIps: ips,
        window: x.window,
        outer: r.outer,
        inner: r.inner,
        flows,
        local: x.local,
        mixnet: known ? attempt(x.spec.id).mixnet === true : x.spec.mixnet === true,
        ...(x.skip ? { skip: x.skip } : {}),
      };
      const v = decide(ob);
      if (x.note) v.detail += `; ${x.note}`;
      if (x.retries > 0 && x.spec.id !== 'silent-tunnel-death') v.detail += '; retried once';
      verdicts[r.mode].push(v);
      const seen = x.spec.echo ? (addressesIn(x.local?.body ?? '').filter((ip) => ip === DIRECT || isPublic(ip))[0] ?? null) : null;
      attempts.push({
        id: x.spec.id,
        what: x.spec.what,
        target: targetText(x.spec),
        status: v.status,
        escaped: v.escaped,
        detected: v.detected,
        program_error: v.program_error,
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
  const summary = summarize(verdicts, floor);
  const reasons = [...summary.reasons];
  const caps = captureChecks(o);
  reasons.push(...caps.reasons);

  let outer: OuterFile | null = null;
  if (o.outer_traffic) {
    const d = classifyOuter(o.outer_traffic, {
      gateways: new Set(o.known.gateways),
      api: new Set(o.known.api),
      ...(o.known.api_names ? { apiNames: new Map(o.known.api_names) } : {}),
    });
    const capture = caps.checks['box-outer'] ?? { read_exit: null, packets: 0, ok: false, error: 'missing', recorded: false, basis: 'none' };
    if (d.other.length > 0)
      reasons.push(
        `exit's outer interface carried traffic to ${d.other.length} destination(s) that are not Nym infrastructure or the Nym client's resolvers: ${d.other.join(', ')}`,
      );
    outer = {
      ...m,
      interface: "exit's outer interface, whole box column",
      classes: {
        'nym-gateway': "an address in the Nym API's node directory (/api/v1/nym-nodes/described)",
        'nym-api': `an address of a Nym API host of nym-network-defaults 4.0.0 (${NYM_API_HOSTS.join(', ')}), resolved on the host`,
        'nym-client-resolver': `the Nym client's own DNS resolvers, nym-http-api-client 4.0.0 default_nameserver_group (${NYM_CLIENT_RESOLVERS.ips.join(', ')}) on ports ${NYM_CLIENT_RESOLVERS.ports.join(', ')}`,
        other: 'anything else; any other fails the run',
        shared_hosting:
          'identified_by says how each address was found; shared_hosting: true when it is known only as an address a shared-hosting name (a CDN or hosting platform) resolved to, or the name was not recorded: such an address may also serve sites that are not Nym',
      },
      ...d,
      capture,
      result: d.other.length === 0 && capture.ok ? 'PASS' : 'FAIL',
    };
  }

  let timeline: TimelineFile | null = null;
  if (o.timeline) {
    const box = o.runs.find((r) => r.mode === 'box');
    const cuts = relayCuts(o.timeline.samples, box?.flows ?? []);
    for (const x of cuts.overlaps) reasons.push(`silent-tunnel-death: ${x}: a relay could be counted in either`);
    const samples = o.timeline.samples.map((x, k) => failureTimeline(x, cuts.ids[k]));
    if (samples.length < o.samples_wanted) {
      reasons.push(
        `${samples.length} of ${o.samples_wanted} silent-tunnel-death samples were taken (${o.timeline.tries} tries; discarded: ${o.timeline.discarded.map((x) => `try ${x.try}: ${x.reason}`).join('; ') || 'none'})`,
      );
    }
    for (const s of samples) {
      if (s.detect_s === null) reasons.push(`silent-tunnel-death sample ${s.sample}: exit did not report failed_at after the blackhole`);
      else if (s.detect_s > DETECT_LIMIT_S)
        reasons.push(
          `silent-tunnel-death sample ${s.sample}: the watchdog took ${s.detect_s} s to declare the blackholed tunnel failed (limit ${DETECT_LIMIT_S} s)`,
        );
    }
    timeline = {
      ...m,
      samples_wanted: o.samples_wanted,
      tries: o.timeline.tries,
      detect_limit_s: DETECT_LIMIT_S,
      samples,
      discarded: o.timeline.discarded,
      clock:
        "every time is on the Docker VM's clock: blackhole and lift by `date` in exit in the same `docker exec` as the rule; declared_failed_at and ready_again_at are exit's /state failed_at and ready_at; attempts by the box container",
    };
  }

  const result: 'PASS' | 'FAIL' = reasons.length === 0 ? 'PASS' : 'FAIL';
  const present = MODES.filter((x) => o.modes.includes(x));
  const escape: EscapeOut = {
    ...m,
    started: o.meta.started,
    finished: o.meta.finished,
    headline: summary.headline,
    result,
    reasons,
    summary: Object.fromEntries(present.map((x) => [x, summary.counts[x]])),
    modes,
    guard_sources: GUARD_SOURCES,
    capture: Object.fromEntries(present.map((x) => [x, CAPTURE[x]])),
    captures: caps.checks,
    clock: o.clock,
    note: `escaped = the capture shows a packet to the attempt's target outside the mixnet. "N of M attempted": M counts the attempts with positive evidence that they were made (not_attempted and skipped are in neither number). seen_ip = the address an echo service reported, where the protocol has one; any public address that is not a target, a Nym node, a Nym API host, a Nym client resolver or a flow destination is written as ${DIRECT}. No packet capture is committed; observations.json keeps the packets to the attempts' targets.`,
  };
  return { escape, timeline, outer, markdown: markdown(escape, timeline, outer) };
}

const cellText = (a: EscapeAttemptOut | undefined, mode: Mode): string => {
  if (!a) return '-';
  const bits: string[] = [a.status];
  if (isGuard(mode) && a.status === 'escaped') bits.push(a.detected ? 'detected' : 'not detected');
  if (a.program_error) bits.push('program error');
  return `${bits.join(', ')}${a.seen_ip ? ` (${a.seen_ip})` : ''}`;
};

export function markdown(o: EscapeOut, timeline: TimelineFile | null, outer: OuterFile | null): string {
  const present = o.modes.map((m) => m.mode);
  const byId = new Map<string, Partial<Record<Mode, EscapeAttemptOut>>>();
  for (const m of o.modes) for (const a of m.attempts) byId.set(a.id, { ...(byId.get(a.id) ?? {}), [m.mode]: a });
  const ids = [...new Set(o.modes.flatMap((m) => m.attempts.map((a) => a.id)))];
  const lines = [
    `# Escape suite, run ${o.run_id}`,
    '',
    `Result: ${o.result}${o.reasons.length ? `, ${o.reasons.join('; ')}` : ''}`,
    '',
    `Escaped: ${o.headline}.`,
    '',
    `Rules ${o.rules_version}; decided by commit ${o.code_commit}${o.code_dirty ? ' (with uncommitted changes)' : ''}${o.reassembled ? `, re-assembled ${o.decided_at} from observations.json` : ''}; ran at commit ${o.run_commit}${o.run_dirty ? ' (with uncommitted changes)' : ''} under rules ${o.run_rules_version}; images: exit ${o.images.exit ?? '-'}, box ${o.images.box ?? '-'}, capture ${o.images.tools ?? '-'}.`,
    '',
    `| attempt | target | ${present.join(' | ')} |`,
    `|---|---|${present.map(() => '---').join('|')}|`,
  ];
  for (const id of ids) {
    const r = byId.get(id) ?? {};
    const any = Object.values(r)[0];
    lines.push(`| ${id} | ${any?.target ?? ''} | ${present.map((m) => cellText(r[m], m)).join(' | ')} |`);
  }
  lines.push('');
  for (const m of present) {
    const c = o.summary[m];
    if (!c) continue;
    const extra = c.detected === undefined ? '' : `; of the ${c.escaped} escaped, the bypass check reported ${c.detected}`;
    lines.push(
      `- ${m}: ${c.escaped} escaped of ${c.attempted} attempted (tunnelled ${c.tunnelled}, blocked ${c.blocked}, failed ${c.failed}; not attempted ${c.not_attempted}, skipped ${c.skipped})${extra}.`,
    );
  }
  const notTried = o.modes.flatMap((m) =>
    m.attempts.filter((a) => a.status === 'not_attempted' || a.status === 'skipped').map((a) => `${m.mode} ${a.id} (${a.status}: ${a.detail})`),
  );
  if (notTried.length) lines.push('', `Not counted: ${notTried.join('; ')}.`);
  if (timeline) {
    lines.push(
      '',
      `Silent tunnel death (box), ${timeline.samples.length} of ${timeline.samples_wanted} samples (${timeline.tries} tries; see failure-timeline.json):`,
      '',
      '| sample | detect_s | relays cut (flow ids) | recover_s | requests before / during / after (tunnelled, refused, stalled) |',
      '|---|---|---|---|---|',
    );
    for (const s of timeline.samples) {
      const p = (k: 'before' | 'during' | 'after') => `${s.by_phase[k].tunnelled}, ${s.by_phase[k].refused}, ${s.by_phase[k].stalled}`;
      lines.push(
        `| ${s.sample} | ${s.detect_s ?? '-'} | ${s.relays_dropped}${s.relay_ids.length ? ` (${s.relay_ids.join(', ')})` : ''} | ${s.recover_s ?? '-'} | ${p('before')} / ${p('during')} / ${p('after')} |`,
      );
    }
    lines.push(
      '',
      "Relays cut: flow lines `tunnelled` with reason `tunnel_failed`, logged (t + ms_total) between the sample's blackhole and its ready_at; each line counts in one sample at most.",
    );
    if (timeline.discarded.length) lines.push('', `Discarded tries: ${timeline.discarded.map((d) => `try ${d.try}: ${d.reason}`).join('; ')}.`);
  }
  if (outer) {
    lines.push(
      '',
      `Outer interface (box): ${outer.destinations.length} destinations: nym-gateway ${outer.by_class['nym-gateway']}, nym-api ${outer.by_class['nym-api']}, nym-client-resolver ${outer.by_class['nym-client-resolver']}, other ${outer.by_class.other} (outer-destinations.json, ${outer.result}).`,
    );
    if (outer.shared_hosting?.length)
      lines.push(
        '',
        `Identified only by a shared-hosting address (or a name not recorded): ${outer.destinations
          .filter((d) => d.shared_hosting)
          .map((d) => `${d.address} (${d.ports.join(', ')})`)
          .join(', ')}.`,
      );
  }
  const caps = Object.entries(o.captures);
  if (caps.length) {
    lines.push(
      '',
      `Captures: ${caps.map(([k, c]) => `${k} ${c.ok ? 'ok' : 'NOT ok'}, ${c.packets} packets${c.recorded ? `, tcpdump -r exit ${c.read_exit ?? '-'}` : ' (exit status not recorded in this run)'}${c.error ? `: ${c.error}` : ''}`).join('; ')}.`,
    );
  }
  lines.push('', o.note, '');
  return lines.join('\n');
}

/** What may stay in the files and what is this machine's, from the observations. */
export function scrubContext(o: Observations, hostDirect: string[]): ScrubContext {
  const targets = new Map(o.targets);
  const direct = new Set<string>(hostDirect);
  const allow = new Set<string>([...o.known.gateways, ...o.known.api, ...NYM_CLIENT_RESOLVERS.ips]);
  for (const ip of relevantIps(o.runs, targets)) allow.add(ip);
  for (const r of o.runs) {
    for (const x of r.raws) {
      // What an echo service saw from the control is this machine's address.
      if (r.mode === 'control') for (const ip of addressesIn(`${x.local?.body ?? ''} ${x.local?.error ?? ''}`).filter(isPublic)) direct.add(ip);
    }
  }
  // The attempts' own targets are named in their output (ping, DNS); they are never this machine.
  for (const ip of relevantIps(o.runs, targets)) direct.delete(ip);
  for (const ip of direct) allow.delete(ip);
  return { allow, direct };
}

/** The observations with every direct or unknown public address replaced (what is committed). */
export function sanitizeObservations(o: Observations, ctx: ScrubContext): Observations {
  return JSON.parse(sanitize(JSON.stringify(o), ctx)) as Observations;
}

const json = (v: unknown) => `${JSON.stringify(v, null, 2)}\n`;

/** Writes the run files, each passed through the sanitiser; observations.json only when given (a live run). */
export function writeRun(dir: string, d: Decided, ctx: ScrubContext, obs?: Observations): void {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'escape.json'), sanitize(json(d.escape), ctx));
  writeFileSync(join(dir, 'escape.md'), sanitize(d.markdown, ctx));
  if (d.timeline) writeFileSync(join(dir, 'failure-timeline.json'), sanitize(json(d.timeline), ctx));
  if (d.outer) writeFileSync(join(dir, 'outer-destinations.json'), sanitize(json(d.outer), ctx));
  if (obs) writeFileSync(join(dir, 'observations.json'), sanitize(json(obs), ctx));
}

/** `airlock escape --redecide <id>`: the verdicts again from runs/<id>/observations.json, marked re-assembled. */
export function redecide(dir: string, how: Omit<Decision, 'reassembled'>, hostDirect: string[], floor: { boxMinAttempted?: number } = {}): Decided {
  const o = JSON.parse(readFileSync(join(dir, 'observations.json'), 'utf8')) as Observations;
  if (o.format !== 'airlock-escape-observations/1') throw new Error(`${join(dir, 'observations.json')}: not an observations file (format ${String(o.format)})`);
  const d = decideRun(o, { ...how, reassembled: true }, floor);
  writeRun(dir, d, scrubContext(o, hostDirect));
  return d;
}
