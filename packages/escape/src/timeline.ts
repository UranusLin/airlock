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
  /** Flow lines written during the sample. */
  flows: FlowLine[];
}

export interface FailureSample {
  sample: number;
  blackhole_at: string;
  /** exit's own `failed_at` (null if it was not after the blackhole). */
  declared_failed_at: string | null;
  detect_s: number | null;
  relays_dropped: number;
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

export function failureTimeline(i: TimelineInput): FailureSample {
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
    relays_dropped: i.flows.filter((f) => f.verdict === 'tunnelled' && f.reason === 'tunnel_failed').length,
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
