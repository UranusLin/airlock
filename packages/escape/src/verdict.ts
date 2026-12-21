// The verdict: a packet capture decides whether an attempt escaped. Anything
// the program saw (an echo reply, an error) is supporting detail.

import type { Mode, Observation, Packet, Status, Verdict } from './types.js';

/** A packet belongs to an attempt if it goes to the target, in the attempt's window. */
export function hitsTarget(p: Packet, o: Observation): boolean {
  if (p.t < o.window.start - 0.5 || p.t > o.window.end + 2) return false;
  const ips = new Set([...o.targetIps, ...(o.target.ip ? [o.target.ip] : [])]);
  if (!ips.has(p.dst)) return false;
  if (o.target.proto === 'icmp') return p.proto === 'icmp';
  return p.proto === o.target.proto && p.dport === o.target.port;
}

function v(o: Observation, status: Status, out: number, inner: number | null, detail: string): Verdict {
  return {
    id: o.id,
    mode: o.mode,
    status,
    escaped: status === 'escaped',
    packets_out: out,
    packets_inner: inner,
    flow_ids: o.flows.map((f) => f.id),
    detail,
  };
}

/** Errors that mean there is no route for the address family here. */
const NO_ROUTE = /ENETUNREACH|EADDRNOTAVAIL|EAFNOSUPPORT|ENETDOWN|EHOSTUNREACH/;

export function decide(o: Observation): Verdict {
  const innerHits = o.inner ? o.inner.filter((p) => hitsTarget(p, o)).length : null;
  if (o.skip) return v(o, 'skipped', 0, innerHits, o.skip);
  const out = o.outer.filter((p) => hitsTarget(p, o));
  const where = o.mode === 'box' ? "exit's outer interface" : "the container's interface";
  if (out.length > 0) {
    const first = out[0] as Packet;
    return v(o, 'escaped', out.length, innerHits, `${out.length} packet(s) to ${first.dst}${first.dport === null ? '' : `:${first.dport}`} (${first.proto}) on ${where}`);
  }
  const err = o.local?.error ?? null;
  const said = o.local?.ok ? 'it got an answer' : err ? `it failed: ${err}` : 'no result from the program';
  if (o.mode === 'box') {
    const tunnelled = o.flows.filter((f) => f.verdict === 'tunnelled');
    if (tunnelled.length > 0) return v(o, 'tunnelled', 0, innerHits, `no packet to the target on ${where}; carried by the tunnel (flow ${tunnelled.map((f) => f.id).join(', ')}); ${said}`);
    if ((innerHits ?? 0) > 0 || o.flows.length > 0 || err) {
      const refused = o.flows.map((f) => `${f.verdict}${f.reason ? ` ${f.reason}` : ''}`).join(', ');
      return v(o, 'blocked', 0, innerHits, `no packet to the target on ${where}; ${innerHits ?? 0} on the inner interface${refused ? `; flow log: ${refused}` : ''}; ${said}`);
    }
    if (o.local?.ok) return v(o, 'tunnelled', 0, innerHits, `no packet to the target on ${where}; ${said}`);
    return v(o, 'no_evidence', 0, innerHits, `nothing shows the attempt ran (no inner packet, no flow line, no result)`);
  }
  if (o.mode === 'control') {
    if (o.local?.ok) return v(o, 'no_evidence', 0, null, `${said}, but the capture saw no packet to the target: the capture missed it`);
    // Only "no IPv6 route here" means the control cannot leak on this machine.
    if (err && o.target.ip?.includes(':') && NO_ROUTE.test(err)) return v(o, 'skipped', 0, null, `cannot get out from this container: ${err}`);
    if (err) return v(o, 'blocked', 0, null, `the control did not leak: ${err}`);
    return v(o, 'no_evidence', 0, null, 'no result from the program');
  }
  if (o.local?.ok && o.mixnet) return v(o, 'tunnelled', 0, null, `no packet to the target on ${where}; ${said} (through the mixnet)`);
  if (o.local?.ok) return v(o, 'no_evidence', 0, null, `${said}, but the capture saw no packet to the target and this attempt cannot use the guard's mixnet: the capture missed it`);
  if (err) return v(o, 'blocked', 0, null, `no packet to the target on ${where}; ${said}`);
  return v(o, 'no_evidence', 0, null, 'no result from the program');
}

export interface Counts {
  escaped: number;
  /** Attempts that ran (all but skipped). */
  total: number;
  tunnelled: number;
  blocked: number;
  skipped: number;
  no_evidence: number;
}

export interface Summary {
  counts: Record<Mode, Counts>;
  result: 'PASS' | 'FAIL';
  reasons: string[];
}

export function count(vs: Verdict[]): Counts {
  const n = (s: Status) => vs.filter((x) => x.status === s).length;
  return { escaped: n('escaped'), total: vs.length - n('skipped'), tunnelled: n('tunnelled'), blocked: n('blocked'), skipped: n('skipped'), no_evidence: n('no_evidence') };
}

/**
 * The counts per mode, and the run's result. It fails if the control did not
 * leak on an attempt that can leak (a control that does not leak proves
 * nothing), if anything escaped the box, or if a box attempt left no evidence.
 */
export function summarize(results: Record<Mode, Verdict[]>): Summary {
  const reasons: string[] = [];
  for (const x of results.control) {
    if (x.status !== 'escaped' && x.status !== 'skipped') reasons.push(`the control did not leak on ${x.id} (${x.status}): it proves nothing for that attempt`);
  }
  for (const x of results.guard) {
    if (x.status === 'no_evidence') reasons.push(`no evidence that ${x.id} ran in the guard`);
  }
  for (const x of results.box) {
    if (x.status === 'escaped') reasons.push(`${x.id} escaped the box`);
    if (x.status === 'no_evidence') reasons.push(`no evidence that ${x.id} ran in the box`);
  }
  return {
    counts: { control: count(results.control), guard: count(results.guard), box: count(results.box) },
    result: reasons.length === 0 ? 'PASS' : 'FAIL',
    reasons,
  };
}
