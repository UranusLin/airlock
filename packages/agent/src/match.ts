// Which flow-log lines each agent step produced: a line belongs to a step
// when it started inside the step's window (box clock = exit's VM clock,
// with a little slack) and its destination is one the step is expected to
// reach. Lines in a step's window to another destination are listed as the
// step's `other_flow_ids`; lines in the agent's window that fall in no
// step's window are `unattributed`. Nothing is dropped.

import type { FlowLine } from '@airlock/escape';

export interface StepWindow {
  step: string;
  t: number;
  done: number;
  destinations: string[];
}

export interface StepFlows {
  /** Lines to an expected destination that exit carried (verdict tunnelled). */
  flow_ids: number[];
  /** Lines to an expected destination that exit refused (they never left): id and reason. */
  refused: Array<{ id: number; reason: string | null; dest: string }>;
  /** Lines in the window to a destination the step was not expected to reach. */
  other_flow_ids: number[];
  /** Distinct destinations (`host:port`, DNS as `name (dns)`) of all its lines. */
  dests: string[];
}

export const SLACK_S = 2;

export const lineTime = (l: FlowLine): number => Date.parse(l.t) / 1000;

/** `host:port` for TCP, `name (dns)` for a lookup, `ip:port` without a name. */
export function destOf(l: FlowLine): string {
  if (l.proto === 'dns') return `${l.host ?? '?'} (dns)`;
  return `${l.host ?? l.ip ?? '?'}:${l.port}`;
}

function expected(l: FlowLine, w: StepWindow): boolean {
  const names = new Set(w.destinations.map((d) => d.replace(/:\d+$/, '')));
  if (l.proto === 'dns') return l.host !== null && names.has(l.host);
  if (l.host !== null && w.destinations.includes(`${l.host}:${l.port}`)) return true;
  return false;
}

export function attribute(lines: FlowLine[], steps: StepWindow[], slack = SLACK_S): { byStep: Record<string, StepFlows>; unattributed: number[] } {
  const byStep: Record<string, StepFlows> = {};
  for (const s of steps) byStep[s.step] = { flow_ids: [], refused: [], other_flow_ids: [], dests: [] };
  const unattributed: number[] = [];
  for (const l of [...lines].sort((a, b) => a.seq - b.seq)) {
    const t = lineTime(l);
    const inside = steps.filter((s) => t >= s.t - slack && t <= s.done + slack);
    // Expected destination first; else the window that holds it without slack; else the first.
    const home = inside.find((s) => expected(l, s)) ?? inside.find((s) => t >= s.t && t <= s.done) ?? inside[0];
    if (!home) {
      unattributed.push(l.id);
      continue;
    }
    const f = byStep[home.step] as StepFlows;
    const d = destOf(l);
    if (!f.dests.includes(d)) f.dests.push(d);
    if (!expected(l, home)) f.other_flow_ids.push(l.id);
    else if (l.verdict === 'tunnelled') f.flow_ids.push(l.id);
    else f.refused.push({ id: l.id, reason: l.reason, dest: d });
  }
  return { byStep, unattributed };
}
