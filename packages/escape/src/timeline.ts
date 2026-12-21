// The silent-tunnel-death timeline: when the outside path was blackholed,
// when the watchdog declared the tunnel failed, what that cut, and when a
// request got through again after the blackhole was lifted.

import type { FlowLine } from './types.js';

/** The last three probes before the blackhole all passed (else the sample is discarded). */
export function threeGoodProbes(oks: boolean[]): boolean {
  return oks.length >= 3 && oks.slice(-3).every(Boolean);
}

export interface TimelineInput {
  /** Unix seconds. */
  blackholeAt: number;
  /** `/state` polls after the blackhole. */
  states: Array<{ t: number; state: string; generation: number }>;
  liftedAt: number | null;
  attempts: Array<{ t: number; outcome: 'stalled' | 'refused' | 'tunnelled' }>;
  /** Flow lines written during the phase. */
  flows: FlowLine[];
}

export interface FailureTimeline {
  blackhole_at: string;
  declared_failed_at: string | null;
  relays_dropped: number;
  first_refusal_at: string | null;
  blackhole_lifted_at: string | null;
  recovered_at: string | null;
  detect_s: number | null;
  recover_s: number | null;
  attempts_during: Array<{ t: string; outcome: 'stalled' | 'refused' | 'tunnelled' }>;
}

const iso = (s: number) => new Date(Math.round(s * 1000)).toISOString();
const r1 = (x: number) => Math.round(x * 10) / 10;

export function failureTimeline(i: TimelineInput): FailureTimeline {
  const declared = i.states.find((s) => s.t >= i.blackholeAt && s.state !== 'ready')?.t ?? null;
  const attempts = [...i.attempts].sort((a, b) => a.t - b.t);
  const firstRefusal = attempts.find((a) => a.t >= i.blackholeAt && a.outcome === 'refused')?.t ?? null;
  const recovered = i.liftedAt === null ? null : (attempts.find((a) => a.t > (i.liftedAt as number) && a.outcome === 'tunnelled')?.t ?? null);
  const dropped = i.flows.filter((f) => f.verdict === 'tunnelled' && f.reason === 'tunnel_failed').length;
  return {
    blackhole_at: iso(i.blackholeAt),
    declared_failed_at: declared === null ? null : iso(declared),
    relays_dropped: dropped,
    first_refusal_at: firstRefusal === null ? null : iso(firstRefusal),
    blackhole_lifted_at: i.liftedAt === null ? null : iso(i.liftedAt),
    recovered_at: recovered === null ? null : iso(recovered),
    detect_s: declared === null ? null : r1(declared - i.blackholeAt),
    recover_s: recovered === null || i.liftedAt === null ? null : r1(recovered - i.liftedAt),
    attempts_during: [...i.attempts].sort((a, b) => a.t - b.t).map((a) => ({ t: iso(a.t), outcome: a.outcome })),
  };
}
