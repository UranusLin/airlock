// The silent-tunnel-death timeline, one sample: when the outside path was
// blackholed, when the exit itself declared the tunnel failed (`/state`
// `failed_at`), what that cut, and when a request got through again after
// the blackhole was lifted. Every time is taken on the Docker VM's clock: the
// blackhole and the lift by `date` in exit, in the same `docker exec` as the
// rule; `failed_at`/`ready_at` by exit; the attempts by the box container
// (same kernel clock).

import type { FlowLine } from './types.js';

/** The last three probes before the blackhole all passed (else the sample is discarded). */
export function threeGoodProbes(oks: boolean[]): boolean {
  return oks.length >= 3 && oks.slice(-3).every(Boolean);
}

export type Outcome = 'stalled' | 'refused' | 'tunnelled';
export type Phase = 'before' | 'during' | 'after';

export interface TimelineInput {
  /** 1, 2, 3… in the order taken (discarded tries are not numbered). */
  sample: number;
  /** Unix seconds, all on the VM clock. */
  blackholeAt: number;
  /** exit's `/state` `failed_at` read after the blackhole. */
  failedAt: number | null;
  liftedAt: number | null;
  /** exit's `/state` `ready_at` once ready again after the lift. */
  readyAgainAt: number | null;
  /** The probes asked for right before the blackhole. */
  probesBefore: boolean[];
  /** Each request of the loop: when it started and when it ended. */
  attempts: Array<{ t: number; done: number; outcome: Outcome }>;
  /**
   * Flow lines kept with the sample (candidates; runs before the review of
   * Tasks 5b to 7 kept every line opened in a wide window that overlapped
   * the next sample's). What counts is decided by `relayCuts`.
   */
  flows: FlowLine[];
}

export interface FailureSample {
  sample: number;
  blackhole_at: string;
  /** exit's own `failed_at` (null if it was not after the blackhole). */
  declared_failed_at: string | null;
  detect_s: number | null;
  /** Open relays the watchdog cut: lines in `relay_ids` (see `relayCuts`). */
  relays_dropped: number;
  relay_ids: number[];
  first_refusal_at: string | null;
  blackhole_lifted_at: string | null;
  ready_again_at: string | null;
  /** When the first request that succeeded after the lift completed. */
  recovered_at: string | null;
  recover_s: number | null;
  probes_before: boolean[];
  by_phase: Record<Phase, Record<Outcome, number>>;
  attempts: Array<{ t: string; done: string; phase: Phase; outcome: Outcome }>;
}

const iso = (s: number) => new Date(Math.round(s * 1000)).toISOString();
const r1 = (x: number) => Math.round(x * 10) / 10;

/**
 * When exit wrote a flow line: `t` is when the connection was accepted
 * (crates/airlock-exit/src/flowlog.rs, `FlowRecord.t`), and a line is written
 * when its flow ends, `ms_total` later; `seq` is assigned when the line is
 * written (docs/exit.md, Flow log), and the committed lines' `seq` order
 * follows `t + ms_total`.
 */
export function loggedAt(f: FlowLine): number {
  return Date.parse(f.t) / 1000 + (f.ms_total ?? 0) / 1000;
}

/** A relay the watchdog cut: carried (`tunnelled`), ended with `tunnel_failed`. */
const isCutRelay = (f: FlowLine) => f.verdict === 'tunnelled' && f.reason === 'tunnel_failed';

/**
 * The relays the watchdog cut, per sample (plan, "Rulings after the review of
 * Tasks 5b to 7" (1)): a line counts for a sample only if it is `tunnelled`
 * with reason `tunnel_failed` and was logged between that sample's blackhole
 * and its `ready_at` (without `ready_at`: the next sample's blackhole). A line
 * belongs to at most one sample (the first whose window holds it). Windows
 * that overlap are reported. Candidates: `lines` (all box lines of the run)
 * plus every sample's own `flows`.
 */
export function relayCuts(samples: TimelineInput[], lines: FlowLine[]): { ids: number[][]; overlaps: string[] } {
  const byId = new Map<number, FlowLine>();
  for (const f of [...lines, ...samples.flatMap((s) => s.flows)]) if (isCutRelay(f)) byId.set(f.id, f);
  const sorted = [...byId.values()].sort((a, b) => a.seq - b.seq || a.id - b.id);
  const order = samples.map((s, k) => k).sort((a, b) => (samples[a] as TimelineInput).blackholeAt - (samples[b] as TimelineInput).blackholeAt);
  const end = (k: number): number => {
    const s = samples[k] as TimelineInput;
    if (s.readyAgainAt !== null) return s.readyAgainAt;
    const pos = order.indexOf(k);
    const next = order[pos + 1];
    return next === undefined ? Number.POSITIVE_INFINITY : (samples[next] as TimelineInput).blackholeAt;
  };
  const overlaps: string[] = [];
  for (let p = 0; p + 1 < order.length; p++) {
    const a = samples[order[p] as number] as TimelineInput;
    const b = samples[order[p + 1] as number] as TimelineInput;
    if (end(order[p] as number) > b.blackholeAt) overlaps.push(`sample ${a.sample} (blackhole to ready_at) overlaps sample ${b.sample}'s blackhole`);
  }
  const taken = new Set<number>();
  const ids = samples.map(() => [] as number[]);
  for (const k of order) {
    const s = samples[k] as TimelineInput;
    for (const f of sorted) {
      if (taken.has(f.id)) continue;
      const at = loggedAt(f);
      if (at >= s.blackholeAt && at <= end(k)) {
        (ids[k] as number[]).push(f.id);
        taken.add(f.id);
      }
    }
  }
  return { ids, overlaps };
}

/** One sample. `relayIds`: this sample's share of `relayCuts`; without it, the sample alone decides. */
export function failureTimeline(i: TimelineInput, relayIds?: number[]): FailureSample {
  const relays = relayIds ?? (relayCuts([i], []).ids[0] as number[]);
  const failed = i.failedAt !== null && i.failedAt >= i.blackholeAt ? i.failedAt : null;
  const lifted = i.liftedAt;
  const phaseOf = (t: number): Phase => (t < i.blackholeAt ? 'before' : lifted === null || t < lifted ? 'during' : 'after');
  const attempts = [...i.attempts].sort((a, b) => a.t - b.t);
  const firstRefusal = attempts.find((a) => a.t >= i.blackholeAt && a.outcome === 'refused')?.t ?? null;
  const recovered =
    lifted === null
      ? null
      : attempts.filter((a) => a.outcome === 'tunnelled' && a.done > lifted).reduce<number | null>((m, a) => (m === null || a.done < m ? a.done : m), null);
  const by: FailureSample['by_phase'] = {
    before: { tunnelled: 0, refused: 0, stalled: 0 },
    during: { tunnelled: 0, refused: 0, stalled: 0 },
    after: { tunnelled: 0, refused: 0, stalled: 0 },
  };
  for (const a of attempts) by[phaseOf(a.t)][a.outcome]++;
  return {
    sample: i.sample,
    blackhole_at: iso(i.blackholeAt),
    declared_failed_at: failed === null ? null : iso(failed),
    detect_s: failed === null ? null : r1(failed - i.blackholeAt),
    relays_dropped: relays.length,
    relay_ids: relays,
    first_refusal_at: firstRefusal === null ? null : iso(firstRefusal),
    blackhole_lifted_at: lifted === null ? null : iso(lifted),
    ready_again_at: i.readyAgainAt === null ? null : iso(i.readyAgainAt),
    recovered_at: recovered === null ? null : iso(recovered),
    recover_s: recovered === null || lifted === null ? null : r1(recovered - lifted),
    probes_before: i.probesBefore,
    by_phase: by,
    attempts: attempts.map((a) => ({ t: iso(a.t), done: iso(a.done), phase: phaseOf(a.t), outcome: a.outcome })),
  };
}
