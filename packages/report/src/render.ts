// The routing report in Nym's format
// (https://nym.com/docs/developers/routing-report): `# Routing Report:
// Airlock`, the Node version and the tunnel setup time, four parts each
// ending in `Result: PASS` or `Result: FAIL, …`, and a `Limits:` line. Built
// only from the run's files; anything not measured says so.

import type { AgentFile } from '@airlock/agent';
import { BOX_MIN_ATTEMPTED } from '@airlock/escape';
import type { EscapeOut, FailureSample, FlowLine, OuterDestination, OuterFile, TimelineFile } from '@airlock/escape';

import { clearRows, connectFailures, destRows } from './flows.js';
import type { ClearRow, DestRow, OuterSource, StageRange } from './flows.js';
import type { LatencyFile, Manifest, SourceIpFile, TunnelSetup } from './files.js';
import { incompleteFlows, median } from './latency.js';
import type { FlowResult, PathStats } from './latency.js';

export const REPORT_FORMAT = 'airlock-routing-report/1';
export const DIFF_LINK = 'vendor/nym-sdk.airlock.diff';

export interface Inputs {
  runId: string;
  generatedAt: string;
  commit: string;
  dirty: boolean;
  manifest: Manifest | null;
  escape: EscapeOut | null;
  timeline: TimelineFile | null;
  escapeOuter: OuterFile | null;
  agent: AgentFile | null;
  latency: LatencyFile | null;
  sourceip: SourceIpFile | null;
  /** The run's flow-log lines (runs/<id>/flows.jsonl). */
  flows: FlowLine[];
}

export interface Part<T> {
  result: string;
  pass: boolean;
  data: T;
}

export interface ReportJson {
  format: string;
  run_id: string;
  generated_at: string;
  code_commit: string;
  code_dirty: boolean;
  node: string | null;
  tunnel_setup: TunnelSetup | null;
  machine: string;
  flows: Part<{
    rows: DestRow[];
    clearnet: ClearRow[];
    lines: number;
    stages: StageRange[];
    outer_sources: string[];
    unmeasured: string[];
    captures: CaptureNote[];
    shared_hosting: SharedNote[];
  }>;
  source_ip: Part<SourceIpFile | null>;
  bypass: Part<{
    mechanism: string;
    summary: EscapeOut['summary'] | null;
    headline: string | null;
    not_attempted: Array<{ mode: string; id: string; detail: string }>;
    guard_doc_detected: number | null;
    timeline: {
      samples: FailureSample[];
      detect_s: Stat;
      recover_s: Stat;
      relays_dropped: number[];
      relay_ids: Array<number[] | null>;
      detect_limit_s: number | null;
      discarded: number;
    } | null;
    /** The columns that ran, in the order shown. */
    columns: string[];
    /** Attempts per column (the catalogue run in each). */
    attempts: number;
    box_min_attempted: number;
  }>;
  latency: Part<{ flows: FlowResult[]; settings: LatencyFile['settings'] | null; incomplete: string[] }>;
  connect: { connects: number; connect_timeouts: number; stages: string[]; client_connect_timeouts: { latency_mixnet: number | null; agent: number | null } };
  /** Tries that failed in the agent and on the latency mixnet path (all counted, none hidden); `timeouts` includes the client's own connect timeouts (`client_connect`). */
  tries: {
    agent: { attempts: number; failures: number; timeouts: number; client_connect: number } | null;
    latency_mixnet: { attempts: number; failures: number; timeouts: number; client_connect: number } | null;
  };
  /** The agent's step counts when this report was made, and whether it had a key; no Result covers them. */
  agent_steps: { ok: number; skipped: number; failed: number; key: boolean } | null;
  /** How agent.json was decided, when it was re-matched after the run. */
  agent_match: {
    reassembled: boolean;
    redecided_at: string | null;
    first_decision: AgentFile['first_decision'] | null;
    result: string | null;
    reruns: string[][];
  } | null;
  /** From the start of `airlock up` to ready (wall clock), when the manifest has it. */
  up_wall_ms: number | null;
  /** Resumes after `down`, from the manifest. */
  resumes: NonNullable<Manifest['resumes']>;
  limits: string[];
}

/** How one outer capture read back (`recorded: false`: written before tcpdump's exit status was kept; judged by packet count). */
export interface CaptureNote {
  stage: string;
  ok: boolean;
  recorded: boolean;
  packets: number;
  read_exit: number | null;
  error: string | null;
}

/** An outer destination identified only by address (shared hosting, or the Nym API name not recorded). */
export interface SharedNote {
  address: string;
  class: string;
  ports: string[];
  identified_by: string | null;
  seen_in: string[];
}

/** The client's own connect timeout (Node's fetch: 10 s): the sampler records it as a plain failure. */
const CLIENT_CT = /connect timeout|UND_ERR_CONNECT_TIMEOUT/i;
const clientCt = (xs: Array<{ ok: boolean; timeout: boolean; error: string | null }>) =>
  xs.filter((x) => !x.ok && !x.timeout && CLIENT_CT.test(x.error ?? '')).length;
/** Timeouts on one path: the sampler's limit plus the client's own connect timeouts. */
export const timedOut = (p: PathStats): number => p.timeouts + clientCt(p.samples);

export interface Stat {
  n: number;
  min: number | null;
  median: number | null;
  max: number | null;
}

function stat(xs: Array<number | null>): Stat {
  const v = xs.filter((x): x is number => x !== null);
  const m = median(v.map((x) => x * 10));
  return { n: v.length, min: v.length ? Math.min(...v) : null, median: m === null ? null : m / 10, max: v.length ? Math.max(...v) : null };
}

const ranges = (m: Manifest | null): StageRange[] =>
  m
    ? Object.entries(m.stages).flatMap(([stage, s]) =>
        s.seq_from !== undefined && s.seq_to !== undefined && s.seq_to >= s.seq_from ? [{ stage, from: s.seq_from, to: s.seq_to }] : [],
      )
    : [];

function outerSources(i: Inputs): { sources: OuterSource[]; unmeasured: string[]; captures: CaptureNote[] } {
  const sources: OuterSource[] = [];
  const unmeasured: string[] = [];
  const captures: CaptureNote[] = [];
  const note = (
    stage: string,
    dests: OuterDestination[],
    c: { read_exit: number | null; packets: number; ok: boolean; error: string | null; recorded?: boolean } | undefined,
  ): CaptureNote => {
    if (c) return { stage, ok: c.ok, recorded: c.recorded ?? true, packets: c.packets, read_exit: c.read_exit, error: c.error };
    const n = dests.reduce((k, d) => k + d.packets, 0);
    return { stage, ok: n > 0, recorded: false, packets: n, read_exit: null, error: n > 0 ? null : "no packet, and tcpdump's exit status was not recorded" };
  };
  if (i.escapeOuter) {
    sources.push({ stage: 'escape', destinations: i.escapeOuter.destinations });
    captures.push(note('escape', i.escapeOuter.destinations, i.escape?.captures?.['box-outer'] ?? i.escapeOuter.capture));
  } else unmeasured.push('escape (outer-destinations.json missing)');
  if (i.agent) {
    sources.push({ stage: 'agent', destinations: i.agent.outer_destinations.destinations });
    captures.push(note('agent', i.agent.outer_destinations.destinations, i.agent.outer_destinations.capture));
  } else unmeasured.push('agent (agent.json missing)');
  if (i.latency) {
    sources.push({ stage: 'measure', destinations: i.latency.outer_destinations.destinations });
    captures.push(note('measure', i.latency.outer_destinations.destinations, i.latency.outer_destinations.capture));
  } else unmeasured.push('measure (latency.json missing)');
  return { sources, unmeasured, captures };
}

/** Destinations known only by address: flagged shared hosting, or a Nym API address from a file that did not record its name. */
function sharedNotes(sources: OuterSource[]): SharedNote[] {
  const by = new Map<string, SharedNote>();
  for (const s of sources) {
    for (const d of s.destinations) {
      const flagged = d.shared_hosting === true || (d.shared_hosting === undefined && d.class === 'nym-api');
      if (!flagged) continue;
      const n = by.get(d.address) ?? { address: d.address, class: d.class, ports: [], identified_by: null, seen_in: [] };
      for (const p of d.ports) if (!n.ports.includes(p)) n.ports.push(p);
      if (d.identified_by && !/not recorded/.test(d.identified_by) && !n.identified_by) n.identified_by = d.identified_by;
      if (!n.seen_in.includes(s.stage)) n.seen_in.push(s.stage);
      by.set(d.address, n);
    }
  }
  return [...by.values()].sort((a, b) => (a.address < b.address ? -1 : 1));
}

const MODE_ORDER = ['box', 'guard-strict', 'guard-doc', 'control'] as const;

/**
 * agent.json as it stood when this report was made. A re-run that started
 * after the report stage began (`reproduce.json`; the evidence step runs
 * after the report and anchors its SHA-256) is dropped: the steps it wrote
 * give way to the records they replaced (`replaced`), so the report comes
 * out the same from the files after that re-run as before it.
 */
export function agentAtReport(a: AgentFile | null, m: Manifest | null): AgentFile | null {
  const at = m?.stages.report?.started;
  if (!a || !at || !a.reruns?.length) return a;
  const late = a.reruns.filter((r) => Date.parse(r.started) >= Date.parse(at));
  if (!late.length) return a;
  const dropped = new Set(late.flatMap((r) => r.steps));
  // The records the first late re-run replaced (kept under `replaced` since that was recorded); without them the step is left out.
  const before = new Map([...late].reverse().flatMap((r) => (r.replaced ?? []).map((s) => [s.step, s] as const)));
  const steps = (a.steps ?? []).flatMap((s) => (!dropped.has(s.step) ? [s] : before.has(s.step) ? [before.get(s.step)!] : []));
  const all = steps.flatMap((s) => (s.calls ?? []).flatMap((c) => c.attempts));
  return {
    ...a,
    steps,
    reruns: a.reruns.filter((r) => !late.includes(r)),
    summary: {
      ok: steps.filter((s) => s.status === 'ok').length,
      skipped: steps.filter((s) => s.status === 'skipped').length,
      failed: steps.filter((s) => s.status === 'failed').length,
      attempts: all.length,
      failures: all.filter((x) => !x.ok && !x.pending).length,
      timeouts: all.filter((x) => x.timeout).length,
    },
  };
}

export function build(input: Inputs): ReportJson {
  const i: Inputs = { ...input, agent: agentAtReport(input.agent, input.manifest) };
  const st = ranges(i.manifest);
  const { sources, unmeasured, captures } = outerSources(i);
  const clear = clearRows(sources);
  const other = clear.find((r) => r.class === 'other')?.addresses ?? [];
  // A line agent.json matched is the agent's, whatever the seq ranges say (its WebSocket relay was logged after the stage ended).
  const owner = new Map<number, string>();
  for (const s of i.agent?.steps ?? [])
    for (const id of [...(s.flow_ids ?? []), ...(s.refused ?? []).map((x) => x.id), ...(s.other_flow_ids ?? [])]) owner.set(id, 'agent');
  const rows = destRows(i.flows, st, owner);
  const badCaptures = captures.filter((c) => !c.ok);
  const oddLines = i.flows.filter((l) => l.verdict !== 'tunnelled' && l.verdict !== 'refused');

  // Part 1
  let p1: string;
  if (other.length > 0) p1 = `FAIL, direct connections to ${other.join(', ')}`;
  else if (badCaptures.length > 0)
    p1 = `FAIL, exit's outer capture is missing, empty or unreadable: ${badCaptures.map((c) => `${c.stage} (${c.error ?? 'not ok'}${c.read_exit !== null ? `; tcpdump -r exit ${c.read_exit}` : ''}; ${c.packets} packets)`).join('; ')}`;
  else if (oddLines.length > 0) p1 = `FAIL, ${oddLines.length} flow-log line(s) neither tunnelled nor refused`;
  else if (i.flows.length === 0) p1 = 'FAIL, no flow-log lines for this run (flows.jsonl missing or empty)';
  else if (unmeasured.length > 0) p1 = `FAIL, exit's outer interface not captured for: ${unmeasured.join('; ')}`;
  else
    p1 =
      "PASS, every box flow went through the mixnet or was refused by exit; the only clearnet flows on exit's outer interface are the tunnel's own (Nym API, entry gateways, the Nym client's resolver lookups)";

  // Part 2
  const s = i.sourceip;
  let p2: string;
  if (!s || !s.mixnet) p2 = `FAIL, not measured${s ? ': no echo service answered through the mixnet' : ' (sourceip.json missing)'}`;
  else if (!s.differ) p2 = 'FAIL, the mixnet and direct addresses are the same';
  else if (!s.mixnet_is_nym_node)
    p2 =
      "FAIL, the IPs differ but the mixnet address is not in the Nym API's node directory (as fetched): the path may exit through something that is not a Nym node";
  else p2 = "PASS, the IPs differ and the mixnet address is a Nym node's (in the Nym API's node directory)";

  // Part 3
  const e = i.escape;
  const tl = i.timeline;
  const box = e?.summary.box;
  const control = e?.summary.control;
  const escCaps = e?.captures ? Object.entries(e.captures).filter(([, c]) => c && !c.ok) : [];
  let p3: string;
  if (!e || !box) p3 = 'FAIL, not measured (escape.json missing or no box column)';
  else if (box.escaped > 0) p3 = `FAIL, ${box.escaped} of ${box.attempted} attempted escapes left the box outside the mixnet`;
  else if (other.length > 0) p3 = `FAIL, direct connections to ${other.join(', ')}`;
  else if (box.attempted < BOX_MIN_ATTEMPTED)
    p3 = `FAIL, box 0 of ${box.attempted} attempted: below the floor of at least ${BOX_MIN_ATTEMPTED} box attempts with positive evidence that they were made`;
  else if (!control) p3 = 'FAIL, no control column: without a control that escapes, the capture is not shown to see an escape';
  else if (control.escaped === 0) p3 = `FAIL, the control escaped 0 of ${control.attempted} attempted: the capture is not shown to see an escape`;
  else if (!e.captures) p3 = 'FAIL, escape.json records no capture check (decided before it existed): re-decide it with airlock escape --redecide';
  else if (escCaps.length > 0)
    p3 = `FAIL, a capture is missing, empty or unreadable: ${escCaps.map(([k, c]) => `${k} (${c?.error ?? 'not ok'}; ${c?.packets ?? 0} packets)`).join('; ')}`;
  else if (e.result !== 'PASS') p3 = `FAIL, the escape suite failed: ${e.reasons.join('; ')}`;
  else if (!tl || tl.samples.length === 0) p3 = 'FAIL, tunnel failure not measured (failure-timeline.json missing or empty)';
  else
    p3 = `PASS, box 0 of ${box.attempted} attempted (floor: at least ${BOX_MIN_ATTEMPTED}, with a control that escaped: ${control.escaped} of ${control.attempted}); nothing left exit's outer interface except Nym infrastructure`;
  const columns = MODE_ORDER.filter((m) => e?.summary[m] !== undefined);
  const notAttempted = (e?.modes ?? []).flatMap((m) =>
    m.attempts.filter((a) => a.status === 'not_attempted').map((a) => ({ mode: m.mode, id: a.id, detail: a.detail })),
  );
  const timeline = tl
    ? {
        samples: tl.samples,
        detect_s: stat(tl.samples.map((x) => x.detect_s)),
        recover_s: stat(tl.samples.map((x) => x.recover_s)),
        relays_dropped: tl.samples.map((x) => x.relays_dropped),
        relay_ids: tl.samples.map((x) => x.relay_ids ?? null),
        detect_limit_s: tl.detect_limit_s ?? null,
        discarded: tl.discarded.length,
      }
    : null;

  // Part 4
  const lat = i.latency;
  const inc = lat ? incompleteFlows(lat.flows) : [];
  let p4: string;
  if (!lat) p4 = 'FAIL, not measured (latency.json missing)';
  else if (inc.length > 0) p4 = `FAIL, incomplete: ${inc.join('; ')}`;
  else {
    const skipped = lat.flows.filter((f) => f.skipped);
    p4 = `PASS, every timed flow has ${lat.settings.want} successful samples on both paths${skipped.length ? `; skipped: ${skipped.map((f) => `${f.id} (${f.skipped})`).join(', ')}` : ''}`;
  }

  const connect = {
    ...connectFailures(i.flows, st),
    client_connect_timeouts: {
      latency_mixnet: lat ? lat.flows.reduce((n, f) => n + (f.mixnet?.samples.filter((x) => !x.ok && CLIENT_CT.test(x.error ?? '')).length ?? 0), 0) : null,
      agent: i.agent?.steps
        ? i.agent.steps.reduce((n, s) => n + s.calls.reduce((k, c) => k + c.attempts.filter((x) => !x.ok && CLIENT_CT.test(x.error ?? '')).length, 0), 0)
        : null,
    },
  };
  const node = lat?.node.mixnet ?? i.agent?.node ?? null;
  const setup = i.manifest?.tunnel_setup ?? lat?.tunnel_setup ?? null;
  const r: ReportJson = {
    format: REPORT_FORMAT,
    run_id: i.runId,
    generated_at: i.generatedAt,
    code_commit: i.commit,
    code_dirty: i.dirty,
    node,
    tunnel_setup: setup,
    machine: 'one machine: Docker Desktop on macOS (the box and exit run in its Linux VM)',
    flows: {
      result: p1,
      pass: p1.startsWith('PASS'),
      data: {
        rows,
        clearnet: clear,
        lines: i.flows.length,
        stages: st,
        outer_sources: sources.map((x) => x.stage),
        unmeasured,
        captures,
        shared_hosting: sharedNotes(sources),
      },
    },
    source_ip: { result: p2, pass: p2.startsWith('PASS'), data: s },
    bypass: {
      result: p3,
      pass: p3.startsWith('PASS'),
      data: {
        mechanism:
          "the Airlock box: its only route is exit, which carries TCP through one Nym tunnel, answers DNS through DNS over HTTPS inside it and refuses everything else; decided by packet captures on exit's outer and inner interfaces (airlock escape)",
        summary: e?.summary ?? null,
        headline: e?.headline ?? null,
        not_attempted: notAttempted,
        guard_doc_detected: e?.summary['guard-doc']?.detected ?? null,
        timeline,
        columns,
        attempts: Math.max(0, ...(e?.modes ?? []).map((m) => m.attempts.length)) || 15,
        box_min_attempted: BOX_MIN_ATTEMPTED,
      },
    },
    latency: { result: p4, pass: p4.startsWith('PASS'), data: { flows: lat?.flows ?? [], settings: lat?.settings ?? null, incomplete: inc } },
    connect,
    tries: {
      agent: i.agent?.summary
        ? (() => {
            const ct = i.agent.steps ? i.agent.steps.reduce((n, st2) => n + (st2.calls ?? []).reduce((k, c) => k + clientCt(c.attempts), 0), 0) : 0;
            return { attempts: i.agent.summary.attempts, failures: i.agent.summary.failures, timeouts: i.agent.summary.timeouts + ct, client_connect: ct };
          })()
        : null,
      latency_mixnet: lat
        ? lat.flows.reduce(
            (a, f) => ({
              attempts: a.attempts + (f.mixnet?.attempts ?? 0),
              failures: a.failures + (f.mixnet?.failures ?? 0),
              timeouts: a.timeouts + (f.mixnet ? timedOut(f.mixnet) : 0),
              client_connect: a.client_connect + (f.mixnet ? clientCt(f.mixnet.samples) : 0),
            }),
            { attempts: 0, failures: 0, timeouts: 0, client_connect: 0 },
          )
        : null,
    },
    agent_steps: i.agent?.summary
      ? { ok: i.agent.summary.ok, skipped: i.agent.summary.skipped, failed: i.agent.summary.failed, key: i.agent.key === true }
      : null,
    agent_match: i.agent
      ? {
          reassembled: i.agent.reassembled === true,
          redecided_at: i.agent.redecided_at ?? null,
          first_decision: i.agent.first_decision ?? null,
          result: i.agent.result ?? null,
          reruns: (i.agent.reruns ?? []).map((x) => x.steps),
        }
      : null,
    up_wall_ms:
      i.manifest?.stages.up.started && i.manifest.stages.up.finished && i.manifest.stages.up.status === 'done'
        ? Date.parse(i.manifest.stages.up.finished) - Date.parse(i.manifest.stages.up.started)
        : null,
    resumes: i.manifest?.resumes ?? [],
    limits: [],
  };
  r.limits = limits(r);
  return r;
}

/** "a", "a and b", "a, b and c". */
const and = (xs: Array<string | number>): string => (xs.length <= 1 ? xs.join('') : `${xs.slice(0, -1).join(', ')} and ${xs[xs.length - 1]}`);

const pct = (a: number, b: number) => (b === 0 ? 'n/a' : `${Math.round((a / b) * 1000) / 10}%`);
const fmt = (x: number | null, unit = '') => (x === null ? 'n/a' : `${x}${unit}`);

const PR_LINK = '[nymtech/nym#7416](https://github.com/nymtech/nym/pull/7416)';

/**
 * What a report says about the upstream fix is what was true on the day of its run, so a
 * committed report re-renders to the same text. The fix was merged into develop on 2026-12-23;
 * run ids start with the run's date (YYYYMMDD).
 */
export function upstreamFix(runId: string): string {
  return runId.slice(0, 8) < '20261223'
    ? `fix in review in ${PR_LINK}`
    : `fixed upstream by ${PR_LINK}, merged into develop on 2026-12-23 and not in a crate release yet`;
}

export function limits(r: ReportJson): string[] {
  const t = r.bypass.data.timeline;
  const lat = r.latency.data;
  return [
    `Nym SDK patched: nym-sdk 4.0.0 is vendored with a local stop-gap that skips a stalled stream gap after 2 s ([${DIFF_LINK}](../../${DIFF_LINK})); the stall is upstream issue [nymtech/nym#7400](https://github.com/nymtech/nym/issues/7400), ${upstreamFix(r.run_id)}; the patch is dropped when a release carries the fix`,
    `the mixnet is lossy, and a fresh-connect failure rate for the whole path was not measured in this run: exit's own dial through the tunnel (15 s limit) timed out on ${r.connect.connect_timeouts} of ${r.connect.connects} box TCP connections in the ${r.connect.stages.join(' and ')} stage${r.connect.stages.length === 1 ? '' : 's'} (${pct(r.connect.connect_timeouts, r.connect.connects)}; the escape suite's blackholes excluded, they cause timeouts on purpose), but clients can give up first: ${r.connect.client_connect_timeouts.latency_mixnet ?? 'n/a'} latency attempt(s) and ${r.connect.client_connect_timeouts.agent ?? 'n/a'} agent tr(ies) ended in the client's own connect timeout (Node's fetch: 10 s, DNS lookup included), and the latency flows reuse their connections, so few fresh connections were made${r.tries.agent ? `; ${r.tries.agent.failures} of the agent's ${r.tries.agent.attempts} tries failed (${r.tries.agent.timeouts} timed out${r.tries.agent.client_connect ? `, ${r.tries.agent.client_connect} of them by the client's own connect timeout` : ''}), every try recorded in agent.json` : ''}${r.tries.latency_mixnet ? `; ${r.tries.latency_mixnet.failures} of ${r.tries.latency_mixnet.attempts} latency attempts through the mixnet failed (${r.tries.latency_mixnet.timeouts} timed out${r.tries.latency_mixnet.client_connect ? `, ${r.tries.latency_mixnet.client_connect} of them by the client's own connect timeout` : ''}), counted in Part 4` : ''}`,
    ...agentLimits(r),
    ...matchLimits(r),
    ...captureLimits(r),
    ...sharedLimits(r),
    'measured on Docker Desktop on macOS only so far; a Linux host is unverified',
    t
      ? `detection window: the watchdog probes every 30 s and marks the tunnel failed after two failed probes in a row (bound about 75 s; the run fails above ${fmt(t.detect_limit_s, ' s')}); measured ${fmt(t.detect_s.min, ' s')} to ${fmt(t.detect_s.max, ' s')} over ${t.detect_s.n} samples; until then new connections stall and time out, none leaves`
      : 'detection window: not measured in this run',
    'UDP other than DNS is refused (QUIC falls back to TCP); IPv6 is off in the box',
    "on-chain address privacy is out of scope: the RPC provider no longer sees who asks, but still sees which addresses and transactions are asked about; the Nym exit sees the destinations, the entry gateway sees this machine's address",
    `one machine, one run; samples: ${lat.settings ? `${lat.settings.want} successes per flow and path (at most ${lat.settings.cap} attempts)` : 'latency not measured'}, ${t ? `${t.detect_s.n} tunnel-failure samples` : 'no tunnel-failure samples'}`,
  ];
}

/** What no Result here covers: whether the agent's steps succeeded, and the evidence step that comes after the report. */
function agentLimits(r: ReportJson): string[] {
  const a = r.agent_steps;
  if (!a) return [];
  const out = [
    `the agent's steps are not judged by any Result in this report (Part 1 covers where their traffic went, not whether a step succeeded): when this report was made, ${a.ok} ok, ${a.skipped} skipped, ${a.failed} failed (agent.json)`,
  ];
  if (a.key)
    out.push(
      'the evidence step runs after this report and anchors its SHA-256 on BSC testnet (97), so its outcome is in agent.json, not here; it requires only that anchor; the opBNB anchor (attempted only when the agent address has a balance on chain 5611) and the Greenfield upload are extras, recorded as not done when they are not; the Greenfield upload is not done: the unmodified @bnb-chain/mcp 1.6.0 fails in gnfd_create_file before any network use (it looks for a module at a path from its own build machine; docs/bnb-stack.md), so while that version is pinned the upload is not attempted',
    );
  return out;
}

/** agent.json re-matched after the run, and the agent's later re-runs. */
function matchLimits(r: ReportJson): string[] {
  const a = r.agent_match;
  if (!a) return [];
  const out: string[] = [];
  if (a.reassembled) {
    const f = a.first_decision;
    const day = f
      ? f.result === a.result
        ? `the match made on the day said ${f.recorded_result}, and gives ${f.result} under the current rule as well`
        : `the match made on the day said ${f.recorded_result}, and under the current rule (an ok step needs a tunnelled TCP line) it would have given ${f.result}: ${f.reasons.join('; ')}`
      : 'the match made on the day is in the git history of agent.json';
    out.push(
      `agent.json was re-matched from this run's flows.jsonl after the run (${a.redecided_at ?? 'time not recorded'}, airlock agent --redecide): a relay is logged when it ends, and a connection still open when the box exited was logged after the agent stage had read the log; ${day}`,
    );
  }
  if (a.reruns.length)
    out.push(
      `agent.json keeps ${a.reruns.length} later re-run${a.reruns.length === 1 ? '' : 's'} (${a.reruns.map((x) => x.join(', ')).join('; ')}) under reruns, with its own flows and outer capture; that traffic is outside every Result in this report`,
    );
  return out;
}

/** Captures whose tcpdump exit status was not recorded (files written before the check). */
function captureLimits(r: ReportJson): string[] {
  const old = r.flows.data.captures.filter((c) => !c.recorded);
  if (!old.length) return [];
  return [
    `tcpdump -r's exit status was not recorded for the outer capture of ${and(old.map((c) => c.stage))} (judged by packet count: ${and(old.map((c) => c.packets))})`,
  ];
}

/** Outer destinations known only by address. */
function sharedLimits(r: ReportJson): string[] {
  const xs = r.flows.data.shared_hosting;
  if (!xs.length) return [];
  const one = (x: SharedNote) =>
    `${x.address} (${x.class}, ${x.ports.join(', ')}; ${x.identified_by ? `${x.identified_by}, a shared-hosting name` : 'which Nym API host name it was resolved from was not recorded in this run, and the list includes shared CDN names (Vercel, Fastly, media-platform.net)'}, so a direct connection to another site on the same address would be classed the same way)`;
  return [`identified only by address: ${xs.map(one).join(', ')}`];
}

function table(head: string[], rows: string[][]): string {
  const esc = (c: string) => c.replace(/\|/g, '\\|').replace(/\n/g, ' ');
  return [`| ${head.join(' | ')} |`, `|${head.map(() => '---').join('|')}|`, ...rows.map((r) => `| ${r.map(esc).join(' | ')} |`)].join('\n');
}

function pathCells(p: FlowResult['mixnet']): string[] {
  if (!p) return ['n/a', 'n/a', 'n/a'];
  return [fmt(p.median_ms), fmt(p.p95_ms), `${p.successes}/${p.attempts} (${p.failures} failed, ${timedOut(p)} timed out)${p.complete ? '' : ', incomplete'}`];
}

/** What was done outside the box on purpose, as baselines (Nym's page: "the flow is a direct baseline for the latency measurement"). */
function baselines(r: ReportJson): string[] {
  const out: string[] = [];
  if (r.latency.data.settings) {
    const n = r.latency.data.flows.reduce((k, x) => k + (x.direct?.attempts ?? 0), 0);
    out.push(`the direct latency baseline of Part 4 (${n} samples from the control container, an ordinary Docker network)`);
  }
  if (r.source_ip.data?.service)
    out.push(`the direct half of Part 2 (one request to ${r.source_ip.data.service} from this machine; its answer is not written)`);
  if (r.bypass.data.summary) out.push("the escape suite's control, guard-doc and guard-strict columns of Part 3 (ordinary containers)");
  return out;
}

function relaysText(t: NonNullable<ReportJson['bypass']['data']['timeline']>): string {
  const rule = '(a `tunnelled` line with reason `tunnel_failed`, logged (t + ms_total) between the blackhole and ready_at, each line in one sample at most)';
  if (t.relays_dropped.every((n) => n === 0))
    return `Open relays cut by the watchdog: none in any sample; cutting an open relay is not shown by this run. ${rule}.`;
  const ids = t.relay_ids.every((x) => x !== null) ? ` (flow ids ${t.relay_ids.map((x) => (x as number[]).join(', ') || '-').join('; ')})` : '';
  return `Open relays cut by the watchdog: ${t.relays_dropped.join(', ')}${ids} ${rule}.`;
}

function resumeText(r: ReportJson): string {
  return (r.resumes ?? [])
    .map(
      (x) =>
        `; the run was resumed from ${x.from}: stages before it ran on an earlier tunnel (${x.previous_tunnel_setup ? `ready after ${x.previous_tunnel_setup.total_ms} ms` : 'setup not recorded'})`,
    )
    .join('');
}

const COLUMN_TEXT: Record<string, string> = {
  control: 'an ordinary container (`control`)',
  'guard-doc': "Nym's documented Node check (`guard-doc`: `net.client.socket`, detects and does not stop)",
  'guard-strict': "Airlock's enforcing port of that guard (`guard-strict`)",
  box: 'the box',
};

export function markdown(r: ReportJson): string {
  const out: string[] = [];
  const setup = r.tunnel_setup;
  out.push('# Routing Report: Airlock', '');
  out.push(
    `Node ${r.node ?? 'unknown'}. Tunnel ready after ${setup ? `${setup.total_ms} ms (build ${setup.setup_ms} ms + first probe ${setup.first_probe_ms ?? 0} ms${setup.generation > 1 ? `${r.up_wall_ms !== null ? `; \`airlock up\` took ${Math.round(r.up_wall_ms / 100) / 10} s from start to ready` : ''}; the tunnel was generation ${setup.generation}: exit bumps the generation on every lifecycle change (build, start, stop, failure) and does not record which, so that an earlier build did not become ready is an inference, not a record` : ''}${resumeText(r)})` : 'an unmeasured time (no setup recorded)'}.`,
    '',
    `Run \`${r.run_id}\`, code \`${r.code_commit.slice(0, 12)}\`${r.code_dirty ? ' (with uncommitted changes)' : ''}, ${r.machine}. Every program ran unmodified inside the Airlock box; generated from the files in \`runs/${r.run_id}/\` by \`airlock report\`.`,
    '',
  );

  // 1
  const f = r.flows.data;
  out.push('## 1. Outbound flows', '');
  out.push(
    `Every destination in this run's flow log (${f.lines} lines from the box: the escape suite, the agent and the measurements), and every destination seen on exit's outer interface (captured during ${f.outer_sources.join(', ') || 'no stage'}). A box flow is either carried through the mixnet or refused by exit, in which case it never left.`,
    '',
  );
  out.push(
    table(
      ['Flow (destination)', 'Proto', 'Route', 'Lines', 'Seen in', 'Reason for clearnet / refusal'],
      [
        ...f.rows.map((x) => [
          x.dest,
          x.proto,
          x.route,
          x.refused ? `${x.tunnelled} carried, ${x.refused} refused` : `${x.tunnelled}`,
          x.stages.join(', '),
          x.refused
            ? Object.entries(x.reasons)
                .map(([k, v]) => `${k} ×${v}`)
                .join(', ')
            : '',
        ]),
        ...f.clearnet.map((c) => [
          `${c.class}: ${c.addresses.join(', ')}`,
          c.ports.join(', '),
          'clearnet',
          `${c.packets} packets`,
          c.seen_in.join(', '),
          c.reason,
        ]),
      ],
    ),
    '',
  );
  const base = baselines(r);
  if (base.length)
    out.push(
      `The clearnet rows above are everything exit's outer interface carried. Outside the box, on purpose and not part of its traffic: ${base.join('; ')}.`,
      '',
    );
  if (f.unmeasured.length) out.push(`Not captured: ${f.unmeasured.join('; ')}.`, '');
  out.push(`Result: ${r.flows.result}`, '');

  // 2
  const s = r.source_ip.data;
  out.push(`## 2. Source IP seen by an echo service (${s?.service ?? 'none answered'})`, '');
  out.push(
    table(
      ['Path', 'IP'],
      [
        ['Mixnet (from inside the box)', s?.mixnet ?? 'n/a'],
        ['Direct (this machine, documentation address)', s?.direct ?? 'n/a'],
      ],
    ),
    '',
  );
  out.push(
    'The direct address is replaced by the documentation address 203.0.113.7; the two were compared before it was replaced, and no hash of the real address is kept.',
    '',
  );
  out.push(`Result: ${r.source_ip.result}`, '');

  // 3
  const b = r.bypass.data;
  out.push('## 3. Bypass check', '');
  const cols = ['control', 'guard-doc', 'guard-strict', 'box'].filter((m) => b.columns.includes(m));
  const colText = cols.map((m) => COLUMN_TEXT[m] as string);
  out.push(`Mechanism: ${b.mechanism}. The same ${b.attempts} attempts ran in ${cols.length} column${cols.length === 1 ? '' : 's'}: ${and(colText)}.`, '');
  if (b.summary) {
    const modes = ['box', 'guard-strict', 'guard-doc', 'control'] as const;
    out.push(
      table(
        ['Column', 'Escaped', 'Tunnelled', 'Blocked', 'Failed', 'Not attempted', 'Skipped'],
        modes.flatMap((m) => {
          const c = b.summary?.[m];
          return c
            ? [
                [
                  m,
                  `${c.escaped} of ${c.attempted} attempted`,
                  String(c.tunnelled),
                  String(c.blocked),
                  String(c.failed),
                  String(c.not_attempted),
                  String(c.skipped),
                ],
              ]
            : [];
        }),
      ),
      '',
    );
    out.push(
      `Headline: ${b.headline ?? 'n/a'}. The comparison uses \`guard-strict\` because it is the one least favourable to Airlock; Nym's documented check stops less: it detects and does not stop${b.guard_doc_detected !== null ? ` (it detected ${b.guard_doc_detected} of its ${b.summary['guard-doc']?.escaped ?? '?'} escapes)` : ''}.`,
      '',
    );
  }
  if (b.not_attempted.length) {
    out.push('Not attempted (no positive evidence the attempt was made; counted in neither number):', '');
    for (const n of b.not_attempted) out.push(`- ${n.mode} \`${n.id}\`: ${n.detail}`);
    out.push('');
  }
  out.push('### Tunnel failure', '');
  const t = b.timeline;
  if (!t) out.push('Not measured in this run.', '');
  else {
    out.push(
      `exit's outer interface was blackholed from outside (a DROP rule added from the host, not through the control endpoint) while a program in the box kept connecting; ${t.samples.length} samples${t.discarded ? ` (${t.discarded} tries discarded)` : ''}, all shown.`,
      '',
    );
    out.push(
      table(
        ['Sample', 'Blackhole', 'Declared failed', 'Detect s', 'Relays cut', 'Lifted', 'Recovered', 'Recover s'],
        t.samples.map((x) => [
          String(x.sample),
          x.blackhole_at,
          x.declared_failed_at ?? 'n/a',
          fmt(x.detect_s),
          String(x.relays_dropped),
          x.blackhole_lifted_at ?? 'n/a',
          x.recovered_at ?? 'n/a',
          fmt(x.recover_s),
        ]),
      ),
      '',
    );
    out.push(
      `Detection: min ${fmt(t.detect_s.min, ' s')}, median ${fmt(t.detect_s.median, ' s')}, max ${fmt(t.detect_s.max, ' s')} (${t.detect_s.n} samples). Recovery after the blackhole was lifted: min ${fmt(t.recover_s.min, ' s')}, median ${fmt(t.recover_s.median, ' s')}, max ${fmt(t.recover_s.max, ' s')} (${t.recover_s.n} samples). ${relaysText(t)}`,
      '',
    );
    out.push(
      `Detection window: the watchdog probes through the tunnel every 30 s and declares it failed after two failed probes in a row, so a tunnel that dies silently is detected after at most about 75 s; measured ${fmt(t.detect_s.min, ' s')} to ${fmt(t.detect_s.max, ' s')}. During that window new connections stall and time out; none leaves the box by another route, because the box has none.`,
      '',
    );
  }
  out.push(`Result: ${r.bypass.result}`);
  out.push(`Limits: ${r.limits.join('; ')}`, '');

  // 4
  const l = r.latency.data;
  out.push(`## 4. Latency (median and p95 of ${l.settings?.want ?? 20} successful samples per flow and path)`, '');
  out.push(
    `Tunnel setup (once per tunnel, not per flow): ${setup ? `${setup.total_ms} ms (build ${setup.setup_ms} ms + first probe ${setup.first_probe_ms ?? 0} ms)` : 'not recorded'}.`,
    '',
  );
  if (l.settings)
    out.push(
      `Each flow was sampled until ${l.settings.want} successes, at most ${l.settings.cap} attempts, ${l.settings.timeout_ms} ms per attempt; ${l.settings.pacing}; ${l.settings.connections}. Direct path: ${l.settings.direct_path}. Timed out: the sampler's ${l.settings.timeout_ms} ms limit or the client's own connect timeout (Node's fetch, 10 s).`,
      '',
    );
  out.push(
    table(
      ['Flow', 'Mixnet median ms', 'Mixnet p95 ms', 'Mixnet successes/attempts', 'Direct median ms', 'Direct p95 ms', 'Direct successes/attempts'],
      l.flows.map((x) =>
        x.skipped ? [x.what, `skipped: ${x.skipped}`, '', '', `skipped: ${x.skipped}`, '', ''] : [x.what, ...pathCells(x.mixnet), ...pathCells(x.direct)],
      ),
    ),
    '',
  );
  out.push(
    `Part 4 measures time only: a flow passes with ${l.settings?.want ?? 20} successful samples on both paths. The signed-transaction flow times the broadcast (eth_sendRawTransaction) of a 0-value self-transfer and does not wait for it to be mined; it is not the agent's own transactions, whose outcomes are in agent.json and are not judged by any Result here.`,
    '',
  );
  out.push(`Result: ${r.latency.result}`, '');
  return `${out.join('\n')}\n`;
}
