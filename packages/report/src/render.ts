// The routing report in Nym's format
// (https://nym.com/docs/developers/routing-report): `# Routing Report:
// Airlock`, the Node version and the tunnel setup time, four parts each
// ending in `Result: PASS` or `Result: FAIL, …`, and a `Limits:` line. Built
// only from the run's files; anything not measured says so.

import type { AgentFile } from '@airlock/agent';
import type { EscapeOut, FailureSample, FlowLine, OuterFile, TimelineFile } from '@airlock/escape';

import { clearRows, connectFailures, destRows } from './flows.js';
import type { ClearRow, DestRow, OuterSource, StageRange } from './flows.js';
import type { LatencyFile, Manifest, SourceIpFile, TunnelSetup } from './files.js';
import { incompleteFlows, median } from './latency.js';
import type { FlowResult } from './latency.js';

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
  flows: Part<{ rows: DestRow[]; clearnet: ClearRow[]; lines: number; stages: StageRange[]; outer_sources: string[]; unmeasured: string[] }>;
  source_ip: Part<SourceIpFile | null>;
  bypass: Part<{
    mechanism: string;
    summary: EscapeOut['summary'] | null;
    headline: string | null;
    not_attempted: Array<{ mode: string; id: string; detail: string }>;
    guard_doc_detected: number | null;
    timeline: { samples: FailureSample[]; detect_s: Stat; recover_s: Stat; relays_dropped: number[]; detect_limit_s: number | null; discarded: number } | null;
  }>;
  latency: Part<{ flows: FlowResult[]; settings: LatencyFile['settings'] | null; incomplete: string[] }>;
  connect: { connects: number; connect_timeouts: number; stages: string[]; client_connect_timeouts: { latency_mixnet: number | null; agent: number | null } };
  /** Tries that failed in the agent and on the latency mixnet path (all counted, none hidden). */
  tries: { agent: { attempts: number; failures: number; timeouts: number } | null; latency_mixnet: { attempts: number; failures: number; timeouts: number } | null };
  /** From the start of `airlock up` to ready (wall clock), when the manifest has it. */
  up_wall_ms: number | null;
  limits: string[];
}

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
  m ? Object.entries(m.stages).flatMap(([stage, s]) => (s.seq_from !== undefined && s.seq_to !== undefined && s.seq_to >= s.seq_from ? [{ stage, from: s.seq_from, to: s.seq_to }] : [])) : [];

function outerSources(i: Inputs): { sources: OuterSource[]; unmeasured: string[] } {
  const sources: OuterSource[] = [];
  const unmeasured: string[] = [];
  if (i.escapeOuter) sources.push({ stage: 'escape', destinations: i.escapeOuter.destinations });
  else unmeasured.push('escape (outer-destinations.json missing)');
  if (i.agent) sources.push({ stage: 'agent', destinations: i.agent.outer_destinations.destinations });
  else unmeasured.push('agent (agent.json missing)');
  if (i.latency) sources.push({ stage: 'measure', destinations: i.latency.outer_destinations.destinations });
  else unmeasured.push('measure (latency.json missing)');
  return { sources, unmeasured };
}

export function build(i: Inputs): ReportJson {
  const st = ranges(i.manifest);
  const { sources, unmeasured } = outerSources(i);
  const clear = clearRows(sources);
  const other = clear.find((r) => r.class === 'other')?.addresses ?? [];
  const rows = destRows(i.flows, st);
  const oddLines = i.flows.filter((l) => l.verdict !== 'tunnelled' && l.verdict !== 'refused');

  // Part 1
  let p1: string;
  if (other.length > 0) p1 = `FAIL, direct connections to ${other.join(', ')}`;
  else if (oddLines.length > 0) p1 = `FAIL, ${oddLines.length} flow-log line(s) neither tunnelled nor refused`;
  else if (i.flows.length === 0) p1 = 'FAIL, no flow-log lines for this run (flows.jsonl missing or empty)';
  else if (unmeasured.length > 0) p1 = `FAIL, exit's outer interface not captured for: ${unmeasured.join('; ')}`;
  else p1 = "PASS, every box flow went through the mixnet or was refused by exit; the only clearnet flows on exit's outer interface are the tunnel's own (Nym API, entry gateways, the Nym client's resolver lookups)";

  // Part 2
  const s = i.sourceip;
  let p2: string;
  if (!s || !s.mixnet) p2 = `FAIL, not measured${s ? ': no echo service answered through the mixnet' : ' (sourceip.json missing)'}`;
  else if (!s.differ) p2 = 'FAIL, the mixnet and direct addresses are the same';
  else p2 = `PASS, the IPs differ${s.mixnet_is_nym_node ? "; the mixnet address is a Nym node's (in the Nym API's node directory)" : '; the mixnet address is not in the Nym API node directory as fetched'}`;

  // Part 3
  const e = i.escape;
  const tl = i.timeline;
  const box = e?.summary.box;
  let p3: string;
  if (!e || !box) p3 = 'FAIL, not measured (escape.json missing or no box column)';
  else if (box.escaped > 0) p3 = `FAIL, ${box.escaped} of ${box.attempted} attempted escapes left the box outside the mixnet`;
  else if (other.length > 0) p3 = `FAIL, direct connections to ${other.join(', ')}`;
  else if (e.result !== 'PASS') p3 = `FAIL, the escape suite failed: ${e.reasons.join('; ')}`;
  else if (!tl || tl.samples.length === 0) p3 = 'FAIL, tunnel failure not measured (failure-timeline.json missing or empty)';
  else p3 = `PASS, box 0 of ${box.attempted} attempted; nothing left exit's outer interface except Nym infrastructure`;
  const notAttempted = (e?.modes ?? []).flatMap((m) => m.attempts.filter((a) => a.status === 'not_attempted').map((a) => ({ mode: m.mode, id: a.id, detail: a.detail })));
  const timeline = tl
    ? {
        samples: tl.samples,
        detect_s: stat(tl.samples.map((x) => x.detect_s)),
        recover_s: stat(tl.samples.map((x) => x.recover_s)),
        relays_dropped: tl.samples.map((x) => x.relays_dropped),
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

  const CLIENT_CT = /connect timeout|UND_ERR_CONNECT_TIMEOUT/i;
  const connect = {
    ...connectFailures(i.flows, st),
    client_connect_timeouts: {
      latency_mixnet: lat ? lat.flows.reduce((n, f) => n + (f.mixnet?.samples.filter((x) => !x.ok && CLIENT_CT.test(x.error ?? '')).length ?? 0), 0) : null,
      agent: i.agent?.steps ? i.agent.steps.reduce((n, s) => n + s.calls.reduce((k, c) => k + c.attempts.filter((x) => !x.ok && CLIENT_CT.test(x.error ?? '')).length, 0), 0) : null,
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
    flows: { result: p1, pass: p1.startsWith('PASS'), data: { rows, clearnet: clear, lines: i.flows.length, stages: st, outer_sources: sources.map((x) => x.stage), unmeasured } },
    source_ip: { result: p2, pass: p2.startsWith('PASS'), data: s },
    bypass: {
      result: p3,
      pass: p3.startsWith('PASS'),
      data: {
        mechanism: "the Airlock box: its only route is exit, which carries TCP through one Nym tunnel, answers DNS through DNS over HTTPS inside it and refuses everything else; decided by packet captures on exit's outer and inner interfaces (airlock escape)",
        summary: e?.summary ?? null,
        headline: e?.headline ?? null,
        not_attempted: notAttempted,
        guard_doc_detected: e?.summary['guard-doc']?.detected ?? null,
        timeline,
      },
    },
    latency: { result: p4, pass: p4.startsWith('PASS'), data: { flows: lat?.flows ?? [], settings: lat?.settings ?? null, incomplete: inc } },
    connect,
    tries: {
      agent: i.agent?.summary ? { attempts: i.agent.summary.attempts, failures: i.agent.summary.failures, timeouts: i.agent.summary.timeouts } : null,
      latency_mixnet: lat
        ? lat.flows.reduce((a, f) => ({ attempts: a.attempts + (f.mixnet?.attempts ?? 0), failures: a.failures + (f.mixnet?.failures ?? 0), timeouts: a.timeouts + (f.mixnet?.timeouts ?? 0) }), { attempts: 0, failures: 0, timeouts: 0 })
        : null,
    },
    up_wall_ms: i.manifest?.stages.up.started && i.manifest.stages.up.finished && i.manifest.stages.up.status === 'done' ? Date.parse(i.manifest.stages.up.finished) - Date.parse(i.manifest.stages.up.started) : null,
    limits: [],
  };
  r.limits = limits(r);
  return r;
}

const pct = (a: number, b: number) => (b === 0 ? 'n/a' : `${Math.round((a / b) * 1000) / 10}%`);
const fmt = (x: number | null, unit = '') => (x === null ? 'n/a' : `${x}${unit}`);

export function limits(r: ReportJson): string[] {
  const t = r.bypass.data.timeline;
  const lat = r.latency.data;
  return [
    `Nym SDK patched: nym-sdk 4.0.0 is vendored with a local stop-gap that skips a stalled stream gap after 2 s ([${DIFF_LINK}](../../${DIFF_LINK})); the stall is upstream issue [nymtech/nym#7400](https://github.com/nymtech/nym/issues/7400), fix in review in [nymtech/nym#7416](https://github.com/nymtech/nym/pull/7416); the patch is dropped when a release carries the fix`,
    `the mixnet is lossy, and a fresh-connect failure rate for the whole path was not measured in this run: exit's own dial through the tunnel (15 s limit) timed out on ${r.connect.connect_timeouts} of ${r.connect.connects} box TCP connections in the ${r.connect.stages.join(' and ')} stage${r.connect.stages.length === 1 ? '' : 's'} (${pct(r.connect.connect_timeouts, r.connect.connects)}; the escape suite's blackholes excluded, they cause timeouts on purpose), but clients can give up first: ${r.connect.client_connect_timeouts.latency_mixnet ?? 'n/a'} latency attempt(s) and ${r.connect.client_connect_timeouts.agent ?? 'n/a'} agent tr(ies) ended in the client's own connect timeout (Node's fetch: 10 s, DNS lookup included), and the latency flows reuse their connections, so few fresh connections were made${r.tries.agent ? `; ${r.tries.agent.failures} of the agent's ${r.tries.agent.attempts} tries failed (${r.tries.agent.timeouts} timed out), every try recorded in agent.json` : ''}${r.tries.latency_mixnet ? `; ${r.tries.latency_mixnet.failures} of ${r.tries.latency_mixnet.attempts} latency attempts through the mixnet failed (${r.tries.latency_mixnet.timeouts} timed out), counted in Part 4` : ''}`,
    'measured on Docker Desktop on macOS only so far; a Linux host is unverified',
    t
      ? `detection window: the watchdog probes every 30 s and marks the tunnel failed after two failed probes in a row (bound about 75 s; the run fails above ${fmt(t.detect_limit_s, ' s')}); measured ${fmt(t.detect_s.min, ' s')} to ${fmt(t.detect_s.max, ' s')} over ${t.detect_s.n} samples; until then new connections stall and time out, none leaves`
      : 'detection window: not measured in this run',
    'UDP other than DNS is refused (QUIC falls back to TCP); IPv6 is off in the box',
    'on-chain address privacy is out of scope: the RPC provider no longer sees who asks, but still sees which addresses and transactions are asked about; the Nym exit sees the destinations, the entry gateway sees this machine\'s address',
    `one machine, one run; samples: ${lat.settings ? `${lat.settings.want} successes per flow and path (at most ${lat.settings.cap} attempts)` : 'latency not measured'}, ${t ? `${t.detect_s.n} tunnel-failure samples` : 'no tunnel-failure samples'}`,
  ];
}

function table(head: string[], rows: string[][]): string {
  const esc = (c: string) => c.replace(/\|/g, '\\|').replace(/\n/g, ' ');
  return [`| ${head.join(' | ')} |`, `|${head.map(() => '---').join('|')}|`, ...rows.map((r) => `| ${r.map(esc).join(' | ')} |`)].join('\n');
}

function pathCells(p: FlowResult['mixnet']): string[] {
  if (!p) return ['n/a', 'n/a', 'n/a'];
  return [fmt(p.median_ms), fmt(p.p95_ms), `${p.successes}/${p.attempts} (${p.failures} failed, ${p.timeouts} timed out)${p.complete ? '' : ', incomplete'}`];
}

/** What was done outside the box on purpose, as baselines (Nym's page: "the flow is a direct baseline for the latency measurement"). */
function baselines(r: ReportJson): string[] {
  const out: string[] = [];
  if (r.latency.data.settings) {
    const n = r.latency.data.flows.reduce((k, x) => k + (x.direct?.attempts ?? 0), 0);
    out.push(`the direct latency baseline of Part 4 (${n} samples from the control container, an ordinary Docker network)`);
  }
  if (r.source_ip.data?.service) out.push(`the direct half of Part 2 (one request to ${r.source_ip.data.service} from this machine; its answer is not written)`);
  if (r.bypass.data.summary) out.push("the escape suite's control, guard-doc and guard-strict columns of Part 3 (ordinary containers)");
  return out;
}

export function markdown(r: ReportJson): string {
  const out: string[] = [];
  const setup = r.tunnel_setup;
  out.push('# Routing Report: Airlock', '');
  out.push(
    `Node ${r.node ?? 'unknown'}. Tunnel ready after ${setup ? `${setup.total_ms} ms (build ${setup.setup_ms} ms + first probe ${setup.first_probe_ms ?? 0} ms${setup.generation > 1 ? `, tunnel generation ${setup.generation}: ${setup.generation - 1} earlier build${setup.generation > 2 ? 's' : ''} of this exit did not become ready${r.up_wall_ms !== null ? `, and \`airlock up\` took ${Math.round(r.up_wall_ms / 100) / 10} s from start to ready` : ''}` : ''})` : 'an unmeasured time (no setup recorded)'}.`,
    '',
    `Run \`${r.run_id}\`, code \`${r.code_commit.slice(0, 12)}\`${r.code_dirty ? ' (with uncommitted changes)' : ''}, ${r.machine}. Every program ran unmodified inside the Airlock box; generated from the files in \`runs/${r.run_id}/\` by \`airlock report\`.`,
    '',
  );

  // 1
  const f = r.flows.data;
  out.push('## 1. Outbound flows', '');
  out.push(`Every destination in this run's flow log (${f.lines} lines from the box: the escape suite, the agent and the measurements), and every destination seen on exit's outer interface (captured during ${f.outer_sources.join(', ') || 'no stage'}). A box flow is either carried through the mixnet or refused by exit, in which case it never left.`, '');
  out.push(
    table(
      ['Flow (destination)', 'Proto', 'Route', 'Lines', 'Seen in', 'Reason for clearnet / refusal'],
      [
        ...f.rows.map((x) => [x.dest, x.proto, x.route, x.refused ? `${x.tunnelled} carried, ${x.refused} refused` : `${x.tunnelled}`, x.stages.join(', '), x.refused ? Object.entries(x.reasons).map(([k, v]) => `${k} ×${v}`).join(', ') : '']),
        ...f.clearnet.map((c) => [`${c.class}: ${c.addresses.join(', ')}`, c.ports.join(', '), 'clearnet', `${c.packets} packets`, c.seen_in.join(', '), c.reason]),
      ],
    ),
    '',
  );
  const base = baselines(r);
  if (base.length) out.push(`The clearnet rows above are everything exit's outer interface carried. Outside the box, on purpose and not part of its traffic: ${base.join('; ')}.`, '');
  if (f.unmeasured.length) out.push(`Not captured: ${f.unmeasured.join('; ')}.`, '');
  out.push(`Result: ${r.flows.result}`, '');

  // 2
  const s = r.source_ip.data;
  out.push(`## 2. Source IP seen by an echo service (${s?.service ?? 'none answered'})`, '');
  out.push(table(['Path', 'IP'], [['Mixnet (from inside the box)', s?.mixnet ?? 'n/a'], ['Direct (this machine, documentation address)', s?.direct ?? 'n/a']]), '');
  out.push('The direct address is replaced by the documentation address 203.0.113.7; the two were compared before it was replaced, and no hash of the real address is kept.', '');
  out.push(`Result: ${r.source_ip.result}`, '');

  // 3
  const b = r.bypass.data;
  out.push('## 3. Bypass check', '');
  out.push(`Mechanism: ${b.mechanism}. The same 15 attempts ran in four columns: an ordinary container (\`control\`), Nym's documented Node check (\`guard-doc\`: \`net.client.socket\`, detects and does not stop), Airlock's enforcing port of that guard (\`guard-strict\`), and the box.`, '');
  if (b.summary) {
    const modes = ['box', 'guard-strict', 'guard-doc', 'control'] as const;
    out.push(
      table(
        ['Column', 'Escaped', 'Tunnelled', 'Blocked', 'Failed', 'Not attempted', 'Skipped'],
        modes.flatMap((m) => {
          const c = b.summary?.[m];
          return c ? [[m, `${c.escaped} of ${c.attempted} attempted`, String(c.tunnelled), String(c.blocked), String(c.failed), String(c.not_attempted), String(c.skipped)]] : [];
        }),
      ),
      '',
    );
    out.push(`Headline: ${b.headline ?? 'n/a'}. The comparison uses \`guard-strict\` because it is the one least favourable to Airlock; Nym's documented check stops less: it detects and does not stop${b.guard_doc_detected !== null ? ` (it detected ${b.guard_doc_detected} of its ${b.summary['guard-doc']?.escaped ?? '?'} escapes)` : ''}.`, '');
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
    out.push(`exit's outer interface was blackholed from outside (a DROP rule added from the host, not through the control endpoint) while a program in the box kept connecting; ${t.samples.length} samples${t.discarded ? ` (${t.discarded} tries discarded)` : ''}, all shown.`, '');
    out.push(
      table(
        ['Sample', 'Blackhole', 'Declared failed', 'Detect s', 'Relays dropped', 'Lifted', 'Recovered', 'Recover s'],
        t.samples.map((x) => [String(x.sample), x.blackhole_at, x.declared_failed_at ?? 'n/a', fmt(x.detect_s), String(x.relays_dropped), x.blackhole_lifted_at ?? 'n/a', x.recovered_at ?? 'n/a', fmt(x.recover_s)]),
      ),
      '',
    );
    out.push(`Detection: min ${fmt(t.detect_s.min, ' s')}, median ${fmt(t.detect_s.median, ' s')}, max ${fmt(t.detect_s.max, ' s')} (${t.detect_s.n} samples). Recovery after the blackhole was lifted: min ${fmt(t.recover_s.min, ' s')}, median ${fmt(t.recover_s.median, ' s')}, max ${fmt(t.recover_s.max, ' s')} (${t.recover_s.n} samples). Relays dropped: ${t.relays_dropped.join(', ')}.`, '');
    out.push(`Detection window: the watchdog probes through the tunnel every 30 s and declares it failed after two failed probes in a row, so a tunnel that dies silently is detected after at most about 75 s; measured ${fmt(t.detect_s.min, ' s')} to ${fmt(t.detect_s.max, ' s')}. During that window new connections stall and time out; none leaves the box by another route, because the box has none.`, '');
  }
  out.push(`Result: ${r.bypass.result}`);
  out.push(`Limits: ${r.limits.join('; ')}`, '');

  // 4
  const l = r.latency.data;
  out.push(`## 4. Latency (median and p95 of ${l.settings?.want ?? 20} successful samples per flow and path)`, '');
  out.push(`Tunnel setup (once per tunnel, not per flow): ${setup ? `${setup.total_ms} ms (build ${setup.setup_ms} ms + first probe ${setup.first_probe_ms ?? 0} ms)` : 'not recorded'}.`, '');
  if (l.settings) out.push(`Each flow was sampled until ${l.settings.want} successes, at most ${l.settings.cap} attempts, ${l.settings.timeout_ms} ms per attempt; ${l.settings.pacing}; ${l.settings.connections}. Direct path: ${l.settings.direct_path}.`, '');
  out.push(
    table(
      ['Flow', 'Mixnet median ms', 'Mixnet p95 ms', 'Mixnet successes/attempts', 'Direct median ms', 'Direct p95 ms', 'Direct successes/attempts'],
      l.flows.map((x) => (x.skipped ? [x.what, `skipped: ${x.skipped}`, '', '', `skipped: ${x.skipped}`, '', ''] : [x.what, ...pathCells(x.mixnet), ...pathCells(x.direct)])),
    ),
    '',
  );
  out.push(`Result: ${r.latency.result}`, '');
  return `${out.join('\n')}\n`;
}
