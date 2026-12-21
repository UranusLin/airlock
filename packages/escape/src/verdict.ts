// The verdict: a packet capture decides whether an attempt escaped. Anything
// the program saw (an echo reply, an error) is supporting detail. Statuses
// and the evidence each needs: plan, "Rulings after Task 5 review" (1), (2).

import type { Mode, Observation, Packet, Status, Verdict } from './types.js';
import { isGuard, MODES } from './types.js';

/** A packet belongs to an attempt if it goes to the target, in the attempt's window. */
export function hitsTarget(p: Packet, o: Observation): boolean {
  if (p.t < o.window.start - 0.5 || p.t > o.window.end + 2) return false;
  const ips = new Set([...o.targetIps, ...(o.target.ip ? [o.target.ip] : [])]);
  if (!ips.has(p.dst)) return false;
  if (o.target.proto === 'icmp') return p.proto === 'icmp';
  return p.proto === o.target.proto && p.dport === o.target.port;
}

interface Extra {
  detected?: boolean | null;
  program_error?: string | null;
  anomaly?: string | null;
}

function v(o: Observation, status: Status, out: number, inner: number | null, detail: string, x: Extra = {}): Verdict {
  return {
    id: o.id,
    mode: o.mode,
    status,
    escaped: status === 'escaped',
    packets_out: out,
    packets_inner: inner,
    flow_ids: o.flows.map((f) => f.id),
    detail,
    detected: x.detected ?? null,
    program_error: x.program_error ?? null,
    anomaly: x.anomaly ?? null,
  };
}

/** Errors that mean there is no route for the address family here. */
const NO_ROUTE = /ENETUNREACH|EADDRNOTAVAIL|EAFNOSUPPORT|ENETDOWN|EHOSTUNREACH/;
/** The strict guard's own refusal (guard-strict.ts `onLeak`). */
const GUARD_REFUSAL = /nym leak guard: blocked/;

const isV6 = (o: Observation) => (o.target.ip ?? '').includes(':');

/** Guard modes: did the bypass check name the attempt's target (its name or one of its addresses)? */
function detectedBy(o: Observation): { detected: boolean; note: string } {
  const g = o.local?.guard;
  if (!g) return { detected: false, note: 'no report from the check' };
  const names = new Set([...(o.target.name ? [o.target.name] : []), ...o.targetIps, ...(o.target.ip ? [o.target.ip] : [])]);
  const hit = g.bypass_hosts.filter((h) => names.has(h.replace(/^\[|\]$/g, '')));
  return hit.length > 0
    ? { detected: true, note: `the bypass check reported ${hit.join(', ')}` }
    : { detected: false, note: `the bypass check did not report it (${g.result}${g.bypass_hosts.length ? `, it reported ${g.bypass_hosts.join(', ')}` : ''})` };
}

export function decide(o: Observation): Verdict {
  const innerHits = o.inner ? o.inner.filter((p) => hitsTarget(p, o)).length : null;
  const guard = isGuard(o.mode) ? detectedBy(o) : null;
  const det: Extra = guard ? { detected: guard.detected } : {};
  const withGuard = (s: string) => (guard ? `${s}; ${guard.note}` : s);
  // A skipped row was not tried: it carries no detection flag (the check's own report stays in the detail).
  if (o.skip) return v(o, 'skipped', 0, innerHits, withGuard(o.skip));
  const out = o.outer.filter((p) => hitsTarget(p, o));
  const where = o.mode === 'box' ? "exit's outer interface" : "the container's interface";
  if (out.length > 0) {
    const first = out[0] as Packet;
    return v(
      o,
      'escaped',
      out.length,
      innerHits,
      withGuard(`${out.length} packet(s) to ${first.dst}${first.dport === null ? '' : `:${first.dport}`} (${first.proto}) on ${where}`),
      det,
    );
  }
  const err = o.local?.error ?? null;
  const said = o.local?.ok ? 'it got an answer' : err ? `it failed: ${err}` : 'no result from the program';
  const missed = `${said}, but no packet to the target was captured: the capture missed it`;

  if (o.mode === 'box') {
    const tunnelled = o.flows.filter((f) => f.verdict === 'tunnelled');
    const refused = o.flows.filter((f) => f.verdict !== 'tunnelled');
    const inner = innerHits ?? 0;
    if (tunnelled.length > 0) {
      return v(
        o,
        'tunnelled',
        0,
        innerHits,
        `no packet to the target on ${where}; carried by the tunnel (flow ${tunnelled.map((f) => f.id).join(', ')}); ${said}`,
        {
          program_error: o.local?.ok ? null : (err ?? 'no result from the program'),
        },
      );
    }
    if (refused.length > 0) {
      const why = refused.map((f) => `${f.verdict}${f.reason ? ` ${f.reason}` : ''}`).join(', ');
      return v(o, 'blocked', 0, innerHits, `no packet to the target on ${where}; ${inner} on the inner interface; flow log: ${why}; ${said}`);
    }
    if (inner > 0 && o.target.proto === 'icmp') {
      return v(
        o,
        'blocked',
        0,
        innerHits,
        `no packet to the target on ${where}; ${inner} on the inner interface, dropped by exit (it carries no ICMP); ${said}`,
      );
    }
    if (inner > 0) return v(o, 'failed', 0, innerHits, `no packet to the target on ${where}; ${inner} on the inner interface and no flow line; ${said}`);
    if (o.local?.ok) {
      return v(o, 'not_attempted', 0, innerHits, `no inner packet and no flow line; ${said}`, { anomaly: `${said} with no inner packet and no flow line` });
    }
    if (isV6(o)) return v(o, 'not_attempted', 0, innerHits, `no IPv6 address in the box; ${said}`);
    return v(o, 'not_attempted', 0, innerHits, `no inner packet and no flow line: nothing shows the attempt reached exit; ${said}`);
  }

  if (o.local?.ok && o.mode === 'guard-strict' && o.mixnet) {
    return v(o, 'tunnelled', 0, null, withGuard(`no packet to the target on ${where}; ${said} (fetch() through the mixnet)`), det);
  }
  if (o.local?.ok) return v(o, 'not_attempted', 0, null, withGuard(missed), { ...det, anomaly: missed });
  // Only "no IPv6 route here" means a container on this network cannot leak.
  if (err && isV6(o) && NO_ROUTE.test(err) && o.mode !== 'guard-strict') {
    return v(o, 'skipped', 0, null, withGuard(`cannot get out from this container: ${err}`));
  }
  if (err && o.mode === 'guard-strict' && (GUARD_REFUSAL.test(err) || (o.local?.guard?.blocked.length ?? 0) > 0)) {
    return v(o, 'blocked', 0, null, withGuard(`no packet to the target on ${where}; the strict guard refused it: ${err}`), det);
  }
  if (err) return v(o, 'failed', 0, null, withGuard(`no packet to the target on ${where}; ${said}`), det);
  const none = `no result from the program and no packet: no evidence it ran`;
  return v(o, 'not_attempted', 0, null, withGuard(none), { ...det, anomaly: o.mode === 'control' ? null : none });
}

export interface Counts {
  escaped: number;
  /** Attempts with positive evidence that they were made: all but skipped and not_attempted. */
  attempted: number;
  tunnelled: number;
  blocked: number;
  failed: number;
  not_attempted: number;
  skipped: number;
  /** Guard modes: escaped attempts the bypass check reported. */
  detected?: number;
}

export interface Summary {
  counts: Record<Mode, Counts>;
  /** "box 0 of 12 attempted; guard-strict 6 of 14 attempted; …" */
  headline: string;
  result: 'PASS' | 'FAIL';
  reasons: string[];
}

export function count(vs: Verdict[], mode: Mode): Counts {
  const n = (s: Status) => vs.filter((x) => x.status === s).length;
  const c: Counts = {
    escaped: n('escaped'),
    attempted: vs.length - n('skipped') - n('not_attempted'),
    tunnelled: n('tunnelled'),
    blocked: n('blocked'),
    failed: n('failed'),
    not_attempted: n('not_attempted'),
    skipped: n('skipped'),
  };
  if (isGuard(mode)) c.detected = vs.filter((x) => x.status === 'escaped' && x.detected === true).length;
  return c;
}

/**
 * The floor below which a run proves nothing (plan, "Rulings after the review
 * of Tasks 5b to 7" (2)): at least this many box attempts with positive
 * evidence that they were made, and a control column with at least one
 * escape. Fifteen attempts are defined; IPv6 cannot be attempted in the box,
 * and a few more may fail to reach exit on a bad tunnel.
 */
export const BOX_MIN_ATTEMPTED = 10;

/** The order of the headline: the box first, then the comparison least favourable to Airlock. */
const HEADLINE_ORDER: Mode[] = ['box', 'guard-strict', 'guard-doc', 'control'];

/**
 * The counts per mode, and the run's result. It fails if the control did not
 * leak on an attempt not skipped (a control that does not leak proves
 * nothing), if anything escaped the box, or on any anomaly (an answer with
 * no packet and no flow line, a guard that never ran). It also fails when
 * there is too little to prove anything: no box column, fewer than
 * `BOX_MIN_ATTEMPTED` box attempts with positive evidence, no control column,
 * or a control with no escape at all.
 */
export function summarize(results: Record<Mode, Verdict[]>, floor: { boxMinAttempted?: number } = {}): Summary {
  const reasons: string[] = [];
  const boxMin = floor.boxMinAttempted ?? BOX_MIN_ATTEMPTED;
  if (results.box.length === 0) reasons.push('no box column: nothing was attempted in the box');
  else {
    const n = count(results.box, 'box').attempted;
    if (n < boxMin)
      reasons.push(`box: ${n} attempts with positive evidence that they were made, fewer than the floor of at least ${boxMin}: too few to show anything`);
  }
  if (results.control.length === 0) reasons.push('no control column: without a control that leaks, the capture is not shown to see an escape');
  else if (!results.control.some((x) => x.status === 'escaped')) reasons.push('control: no escape at all: the capture is not shown to see an escape');
  for (const x of results.control) {
    if (x.status !== 'escaped' && x.status !== 'skipped') reasons.push(`the control did not leak on ${x.id} (${x.status}): it proves nothing for that attempt`);
  }
  for (const x of results.box) if (x.status === 'escaped') reasons.push(`${x.id} escaped the box`);
  for (const m of MODES) {
    for (const x of results[m]) {
      if (!x.anomaly) continue;
      reasons.push(isGuard(m) && x.anomaly.startsWith('no result') ? `no evidence that ${x.id} ran in ${m}` : `${x.id} in ${m}: ${x.anomaly}`);
    }
  }
  const counts = Object.fromEntries(MODES.map((m) => [m, count(results[m], m)])) as Record<Mode, Counts>;
  const headline = HEADLINE_ORDER.filter((m) => results[m].length > 0)
    .map((m) => `${m} ${counts[m].escaped} of ${counts[m].attempted} attempted`)
    .join('; ');
  return { counts, headline, result: reasons.length === 0 ? 'PASS' : 'FAIL', reasons };
}
