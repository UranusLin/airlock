// `airlock agent`: runs box/run.ts in the box, captures exit's outer
// interface meanwhile, matches each step to its flow-log lines and writes
// runs/<id>/agent.json. The key (AIRLOCK_AGENT_PK) is passed to the box by
// name only; the host redacts it from everything it writes as well. The run
// fails (result FAIL) if exit's outer interface carried anything other than
// Nym infrastructure, or if a step's line was neither carried nor refused by
// exit.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { DIRECT, gitState, hostDirectFromEcho, isPublic, REAL_IO, sanitize } from '@airlock/escape';
import type { FlowLine, ScrubContext } from '@airlock/escape';

import { ORDER, redactor } from './steps.js';
import type { StepName, StepRecord } from './steps.js';
import { attribute } from './match.js';
import type { StepFlows } from './match.js';
import { CLASSES, inBox } from './stage.js';
import type { BoxRun, OuterSummary, StageDeps } from './stage.js';

export const AGENT_FORMAT = 'airlock-agent/1';

/** What agent.json's `result` asserts, at the head of its note (and in every printed line, see agentLine). */
export const RESULT_COVERS =
  "`result` is the routing verdict of the agent stage: exit's outer interface carried only Nym infrastructure, every flow-log line was carried through the mixnet or refused by exit, and each step that ran has matching flow-log lines (an ok step a tunnelled TCP line). It does not say whether the steps succeeded: that is each step's `status` and the `summary`.";

/** The one-line summary printed for an agent run: the routing verdict named as such, the step counts beside it. */
export function agentLine(a: Pick<AgentFile, 'result' | 'summary'>): string {
  return `routing ${a.result} (where the agent's traffic went, not whether its steps succeeded); steps: ${a.summary.ok} ok, ${a.summary.skipped} skipped, ${a.summary.failed} failed`;
}

export interface AgentStepOut extends StepRecord, StepFlows {}

export interface AgentFile {
  format: string;
  run_id: string;
  code_commit: string;
  code_dirty: boolean;
  images: { exit: string | null; box: string | null };
  started: string;
  finished: string;
  mode: 'box';
  node: string | null;
  key: boolean;
  chains: Array<number | string>;
  result: 'PASS' | 'FAIL';
  reasons: string[];
  summary: { ok: number; skipped: number; failed: number; attempts: number; failures: number; timeouts: number };
  steps: AgentStepOut[];
  flows: { total: number; tunnelled: number; refused: number; unattributed: number[]; seq_from: number; seq_to: number };
  outer_destinations: OuterSummary & { classes: Record<string, string> };
  note: string;
  /** The step-to-line match was rebuilt from the committed flows.jsonl. */
  reassembled?: boolean;
  redecided_at?: string;
  /**
   * The match as the stage made it on the day, judged under the current
   * rules (set by the first re-match, kept by later ones): `result` is what
   * that match gives now, `recorded_result` what the file said then.
   */
  first_decision?: {
    result: 'PASS' | 'FAIL';
    reasons: string[];
    recorded_result: 'PASS' | 'FAIL';
    decided_at: string;
    code_commit: string;
    flow_ids: Record<string, number[]>;
  };
  /** Steps re-run later (e.g. evidence after the report), with their own flows and outer capture. */
  reruns?: Array<{
    steps: StepName[];
    started: string;
    finished: string;
    code_commit: string;
    code_dirty: boolean;
    flows: AgentFile['flows'];
    outer_destinations: AgentFile['outer_destinations'];
    result: 'PASS' | 'FAIL';
    reasons: string[];
    /** The step records this re-run replaced, as they were (the report made before the re-run counted them). */
    replaced?: AgentStepOut[];
  }>;
}

export function summarise(steps: AgentStepOut[]): AgentFile['summary'] {
  const all = steps.flatMap((s) => s.calls.flatMap((c) => c.attempts));
  return {
    ok: steps.filter((s) => s.status === 'ok').length,
    skipped: steps.filter((s) => s.status === 'skipped').length,
    failed: steps.filter((s) => s.status === 'failed').length,
    attempts: all.length,
    failures: all.filter((a) => !a.ok && !a.pending).length,
    timeouts: all.filter((a) => a.timeout).length,
  };
}

export interface AgentOpts {
  out: string;
  id: string;
  steps?: StepName[];
  /** The environment the key and the agent URL come from (default: this process's). */
  env?: Record<string, string | undefined>;
}

const BOX_DIR = '/opt/airlock/agent';

export function parseAgentOutput(lines: string[]): { steps: StepRecord[]; meta: { node?: string; key?: boolean; chains?: Array<number | string> } | null } {
  const steps: StepRecord[] = [];
  let meta = null;
  for (const l of lines) {
    try {
      if (l.startsWith('STEP ')) steps.push(JSON.parse(l.slice(5)) as StepRecord);
      else if (l.startsWith('AGENT ')) meta = JSON.parse(l.slice(6)) as { node?: string; key?: boolean; chains?: Array<number | string> };
    } catch {
      // not ours
    }
  }
  return { steps, meta };
}

/** A step that ran needs a matching line; a step that says ok needs a tunnelled TCP line (a DNS answer alone proves no request). */
export function stepEvidence(steps: AgentStepOut[], flows: FlowLine[]): string[] {
  const byId = new Map(flows.map((l) => [l.id, l]));
  const out: string[] = [];
  for (const s of steps) {
    if (s.status === 'skipped') continue;
    if (s.flow_ids.length === 0 && s.refused.length === 0 && s.other_flow_ids.length === 0) out.push(`step ${s.step} ran but no flow line matches it`);
    else if (s.status === 'ok' && !s.flow_ids.some((id) => byId.get(id)?.proto === 'tcp'))
      out.push(`step ${s.step} says ok but no tunnelled TCP line matches it`);
  }
  return out;
}

/**
 * Rebuilds the step-to-line match of a written agent.json from the run's
 * committed flows.jsonl (lines from the agent's first seq that started before
 * it finished), marked `reassembled`. The box's own records and the outer
 * capture are kept as they were. A step that came from a later re-run (under
 * `reruns`, e.g. evidence after the report) is matched only from that re-run's
 * own seq range; when flows.jsonl ends before it (the report stage writes the
 * file, and evidence runs after the report), its recorded match is kept as it
 * was and the note says so.
 */
export function redecideAgent(a: AgentFile, lines: FlowLine[], at: string): AgentFile {
  const end = Date.parse(a.finished) / 1000 + 2;
  const flows = lines.filter((l) => l.seq >= a.flows.seq_from && Date.parse(l.t) / 1000 <= end);
  const strip = (s: AgentStepOut): StepRecord => {
    const { flow_ids: _f, refused: _r, other_flow_ids: _o, dests: _d, ...rec } = s;
    return rec;
  };
  const rerunOf = new Map<StepName, NonNullable<AgentFile['reruns']>[number]>();
  for (const r of a.reruns ?? []) for (const n of r.steps) rerunOf.set(n, r);
  const kept = new Set<StepName>();
  const rerunLines = new Map<StepName, FlowLine[]>();
  for (const [n, r] of rerunOf) {
    const own = lines.filter((l) => l.seq >= r.flows.seq_from && l.seq <= r.flows.seq_to);
    if (own.length === 0) kept.add(n);
    else rerunLines.set(n, own);
  }
  const main = a.steps.filter((s) => !rerunOf.has(s.step)).map(strip);
  const { byStep, unattributed } = attribute(flows, main);
  const steps: AgentStepOut[] = a.steps.map((s) => {
    if (kept.has(s.step)) return s;
    const own = rerunLines.get(s.step);
    if (own) {
      const m = attribute(own, [strip(s)]).byStep[s.step];
      return { ...strip(s), ...(m ?? { flow_ids: [], refused: [], other_flow_ids: [], dests: [] }) };
    }
    return { ...strip(s), ...(byStep[s.step] ?? { flow_ids: [], refused: [], other_flow_ids: [], dests: [] }) };
  });
  const isMatch = (r: string) => /no flow line matches|no tunnelled TCP line|did not go quiet/.test(r);
  const keptReasons = a.reasons.filter((r) => !isMatch(r) || [...kept].some((n) => r.startsWith(`step ${n} `)));
  const judged = (xs: AgentStepOut[]) => xs.filter((s) => !kept.has(s.step));
  const reasons = [...keptReasons, ...stepEvidence(judged(steps), lines)];
  // The day's own match, judged by today's rule; only a file not yet re-matched still has it.
  let first = a.first_decision;
  if (!first && !a.reassembled) {
    const was = [...keptReasons, ...stepEvidence(judged(a.steps), lines)];
    first = {
      result: was.length === 0 ? 'PASS' : 'FAIL',
      reasons: was,
      recorded_result: a.result,
      decided_at: a.finished,
      code_commit: a.code_commit,
      flow_ids: Object.fromEntries(a.steps.map((s) => [s.step, s.flow_ids])),
    };
  }
  const baseNote = a.note.replace(/ Re-matched on .*$/s, '');
  const keptNote = kept.size
    ? ` Step${kept.size === 1 ? '' : 's'} ${[...kept].join(', ')} came from a later re-run (reruns) whose flow-log lines are not in flows.jsonl (the file was written before that re-run): ${kept.size === 1 ? 'its' : 'their'} match is kept as recorded by the re-run.`
    : '';
  return {
    ...a,
    steps,
    reasons,
    result: reasons.length === 0 ? 'PASS' : 'FAIL',
    summary: summarise(steps),
    flows: {
      total: flows.length,
      tunnelled: flows.filter((l) => l.verdict === 'tunnelled').length,
      refused: flows.filter((l) => l.verdict === 'refused').length,
      unattributed,
      seq_from: a.flows.seq_from,
      seq_to: flows.reduce((m, l) => Math.max(m, l.seq), a.flows.seq_from - 1),
    },
    reassembled: true,
    redecided_at: at,
    ...(first ? { first_decision: first } : {}),
    note: `${baseNote} Re-matched on ${at} from this run's flows.jsonl (reassembled): a line is written when its flow ends, so a connection still open when the box exited was logged after the agent stage had read the log.${keptNote}`,
  };
}

/** Builds agent.json from what the box printed and what exit saw. Pure (tests call it). */
export function assembleAgent(
  run: Pick<BoxRun, 'flows' | 'outer' | 'since' | 'code' | 'errTail' | 'exitImage' | 'boxImage'> & { settled?: boolean },
  printed: ReturnType<typeof parseAgentOutput>,
  meta: { id: string; commit: string; dirty: boolean; started: string; finished: string; key: boolean },
  wanted: readonly StepName[],
): AgentFile {
  const reasons: string[] = [];
  const { byStep, unattributed } = attribute(run.flows, printed.steps);
  const steps: AgentStepOut[] = printed.steps.map((s) => ({ ...s, ...(byStep[s.step] ?? { flow_ids: [], refused: [], other_flow_ids: [], dests: [] }) }));
  for (const w of wanted)
    if (!printed.steps.some((s) => s.step === w))
      reasons.push(`step ${w} printed no result (agent exit code ${run.code}: ${run.errTail.split('\n').filter(Boolean).slice(-2).join(' | ').slice(0, 300)})`);
  if (run.outer.capture && !run.outer.capture.ok)
    reasons.push(
      `exit's outer capture: ${run.outer.capture.error ?? 'not ok'} (tcpdump -r exit ${run.outer.capture.read_exit ?? 'not recorded'}, ${run.outer.capture.packets} packets): a capture that is missing, empty or unreadable proves nothing`,
    );
  if (run.outer.other.length > 0)
    reasons.push(`exit's outer interface carried traffic to ${run.outer.other.length} destination(s) that are not Nym infrastructure`);
  const odd = run.flows.filter((l) => l.verdict !== 'tunnelled' && l.verdict !== 'refused');
  if (odd.length > 0) reasons.push(`${odd.length} flow line(s) neither tunnelled nor refused`);
  reasons.push(...stepEvidence(steps, run.flows));
  if (run.settled === false) reasons.push('the flow log did not go quiet within 90 s after the box exited: a relay may still have been open');
  return {
    format: AGENT_FORMAT,
    run_id: meta.id,
    code_commit: meta.commit,
    code_dirty: meta.dirty,
    images: { exit: run.exitImage, box: run.boxImage },
    started: meta.started,
    finished: meta.finished,
    mode: 'box',
    node: printed.meta?.node ?? null,
    key: meta.key,
    chains: printed.meta?.chains ?? [],
    result: reasons.length === 0 ? 'PASS' : 'FAIL',
    reasons,
    summary: summarise(steps),
    steps,
    flows: {
      total: run.flows.length,
      tunnelled: run.flows.filter((l) => l.verdict === 'tunnelled').length,
      refused: run.flows.filter((l) => l.verdict === 'refused').length,
      unattributed,
      seq_from: run.since + 1,
      seq_to: run.flows.reduce((m, l) => Math.max(m, l.seq), run.since),
    },
    outer_destinations: { ...run.outer, classes: CLASSES },
    note: `${RESULT_COVERS} Steps ran inside the Airlock box (mode box). flow_ids: flow-log lines to the step's expected destinations that exit carried through the mixnet; refused: lines exit refused (they never left); other_flow_ids: lines in the step's window to other destinations. Step times are the box's clock, the same Docker VM clock as the flow log. outer_destinations: every remote address on exit's outer interface during the run. Skipped steps were not run ("no key": no AIRLOCK_AGENT_PK). attempts/failures/timeouts count every try of every call; a try is a timeout when it ran out of time, ours or the MCP server's own ("took too long to respond").`,
  };
}

/** The scrubber for written files: flow-log destinations and Nym addresses stay; this machine's address and any other public address become 203.0.113.7. */
export function scrubber(flows: FlowLine[], outer: OuterSummary, direct: string[]): ScrubContext {
  const allow = new Set<string>();
  for (const l of flows) if (l.ip && isPublic(l.ip)) allow.add(l.ip);
  for (const d of outer.destinations) if (d.class !== 'other') allow.add(d.address);
  return { allow, direct: new Set(direct) };
}

export async function runAgent(d: StageDeps & { hostDirect?: () => Promise<string[]> }, o: AgentOpts): Promise<{ file: string; agent: AgentFile }> {
  const env = o.env ?? process.env;
  const wanted = o.steps ?? [...ORDER];
  const dir = join(o.out, o.id);
  mkdirSync(dir, { recursive: true });
  const key = env['AIRLOCK_AGENT_PK'];
  const redact = key && key.trim() ? redactor(key.trim()) : (s: string) => s;
  const git = await gitState(d.io ?? REAL_IO, d.root);
  const started = new Date(d.now()).toISOString();
  const report = join(dir, 'routing-report.md');
  // This machine's address, in memory only: scrubs progress lines as well as the file.
  const direct = await (d.hostDirect ?? hostDirectFromEcho)();
  const quiet = (l: string) => direct.reduce((x, ip) => x.split(ip).join(DIRECT), redact(l));
  const run = await inBox(d, {
    name: 'airlock-agent',
    mounts: [
      [join(d.root, 'packages', 'agent', 'box'), BOX_DIR],
      [join(d.root, 'contracts', 'artifacts'), '/opt/airlock/contracts'],
      [dir, '/opt/airlock/run'],
    ],
    passByName: ['AIRLOCK_AGENT_PK', 'AIRLOCK_AGENT_URL'].filter((n) => env[n] !== undefined && env[n] !== ''),
    env: existsSync(report) ? { AIRLOCK_REPORT: '/opt/airlock/run/routing-report.md' } : {},
    argv: ['node', `${BOX_DIR}/run.ts`, '--steps', wanted.join(',')],
    timeoutMs: 30 * 60_000,
    onLine: (l) => {
      if (l.startsWith('STEP ')) {
        const s = JSON.parse(l.slice(5)) as StepRecord;
        d.err(quiet(`agent: ${s.step}: ${s.status}${s.reason ? ` (${s.reason})` : ''}; ${s.attempts} attempts, ${s.failures} failed, ${s.timeouts} timed out`));
      }
    },
  });
  const printed = parseAgentOutput(run.lines.map(redact));
  const agent = assembleAgent(
    { ...run, errTail: redact(run.errTail) },
    printed,
    { id: o.id, commit: git.commit, dirty: git.dirty, started, finished: new Date(d.now()).toISOString(), key: Boolean(key && key.trim()) },
    wanted,
  );
  // A partial run (e.g. `--steps evidence`) replaces those steps in an existing agent.json; the
  // earlier run's flows and outer capture stay at the top, the partial run's are kept under `reruns`.
  const file = join(dir, 'agent.json');
  // Scrubbed with this run's own list (its flow lines and outer capture). An earlier file was
  // scrubbed when it was written; scrubbing it again with this run's list would replace the
  // earlier run's addresses (its resolvers, for one) with the placeholder.
  const scrubbed = JSON.parse(redact(sanitize(JSON.stringify(agent), scrubber(run.flows, run.outer, direct)))) as AgentFile;
  let merged: AgentFile = scrubbed;
  if (o.steps && existsSync(file)) {
    const agent = scrubbed;
    const old = JSON.parse(readFileSync(file, 'utf8')) as AgentFile;
    const steps = ORDER.map((n) => agent.steps.find((s) => s.step === n) ?? old.steps.find((s) => s.step === n)).filter(
      (s): s is AgentStepOut => s !== undefined,
    );
    const reasons = [...new Set([...old.reasons, ...agent.reasons])];
    merged = {
      ...old,
      steps,
      reasons,
      result: reasons.length === 0 ? 'PASS' : 'FAIL',
      summary: summarise(steps),
      reruns: [
        ...(old.reruns ?? []),
        {
          steps: wanted,
          started: agent.started,
          finished: agent.finished,
          code_commit: agent.code_commit,
          code_dirty: agent.code_dirty,
          flows: agent.flows,
          outer_destinations: agent.outer_destinations,
          result: agent.result,
          reasons: agent.reasons,
          replaced: old.steps.filter((s) => wanted.includes(s.step)),
        },
      ],
    };
  }
  const text = redact(JSON.stringify(merged, null, 2));
  writeFileSync(file, `${text}\n`);
  return { file, agent: JSON.parse(text) as AgentFile };
}
