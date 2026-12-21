// Part 1: every distinct destination in the run's flow log (the box's
// traffic: carried through the mixnet, or refused by exit and never sent),
// and the clearnet rows, which come only from captures of exit's outer
// interface (escape suite, agent, measurements), classed. Any destination
// classed `other` fails the part.

import type { FlowLine, OuterDestination } from '@airlock/escape';

export interface DestRow {
  dest: string;
  proto: string;
  route: 'mixnet' | 'refused by exit';
  tunnelled: number;
  refused: number;
  /** Refusal reasons with counts. */
  reasons: Record<string, number>;
  stages: string[];
}

export interface ClearRow {
  class: string;
  addresses: string[];
  packets: number;
  ports: string[];
  reason: string;
  /** The captures it was seen in. */
  seen_in: string[];
}

export interface StageRange {
  stage: string;
  from: number;
  to: number;
}

export interface OuterSource {
  stage: string;
  destinations: OuterDestination[];
}

export const CLEAR_REASON: Record<string, string> = {
  'nym-gateway': "The tunnel itself: the entry gateway, which carries the mixnet packets (it sees this machine's address, not the destinations)",
  'nym-api': 'The tunnel itself: network topology and exit discovery (the Nym API)',
  'nym-client-resolver': "The tunnel itself: the Nym client's own lookups of the Nym API host (DNS over TLS/HTTPS to public resolvers)",
  other: 'NOT Nym infrastructure: a direct connection',
};

export function lineDest(l: FlowLine): string {
  const distinct = (l as FlowLine & { distinct?: number }).distinct;
  if (distinct !== undefined) return `(overflow summary: ${distinct} distinct destinations)`;
  // Refused UDP carries no destination in the log (exit never reads it; the escape suite takes it from its inner capture).
  if (l.proto === 'udp' && l.ip === null && l.host === null) return '(UDP datagram: destination not logged)';
  // The latency DNS flow asks a fresh random name each time: one row for all of them.
  if (l.proto === 'dns') return (l.host ?? '?').replace(/^airlock-[0-9a-f]{12}\.bnbchain\.org$/, 'airlock-<random>.bnbchain.org (latency DNS samples)');
  if (l.proto === 'udp') return `${l.ip ?? l.host ?? '?'}:${l.port}`;
  return `${l.host ?? l.ip ?? '?'}:${l.port}`;
}

export function stageOf(seq: number, ranges: StageRange[]): string {
  return ranges.find((r) => seq >= r.from && seq <= r.to)?.stage ?? 'between stages';
}

/** `owner`: lines whose stage is known from a run file (agent.json's matched flow ids), whatever the seq ranges say. */
export function destRows(lines: FlowLine[], ranges: StageRange[], owner: ReadonlyMap<number, string> = new Map()): DestRow[] {
  const by = new Map<string, DestRow>();
  for (const l of lines) {
    const dest = lineDest(l);
    const key = `${l.proto} ${dest}`;
    const r = by.get(key) ?? { dest, proto: l.proto, route: 'refused by exit' as const, tunnelled: 0, refused: 0, reasons: {}, stages: [] };
    const n = l.count ?? 1;
    if (l.verdict === 'tunnelled') {
      r.tunnelled += n;
      r.route = 'mixnet';
    } else {
      r.refused += n;
      const why = l.reason ?? 'refused';
      r.reasons[why] = (r.reasons[why] ?? 0) + n;
    }
    const st = owner.get(l.id) ?? stageOf(l.seq, ranges);
    if (!r.stages.includes(st)) r.stages.push(st);
    by.set(key, r);
  }
  return [...by.values()].sort((a, b) => (a.proto === b.proto ? (a.dest < b.dest ? -1 : 1) : a.proto < b.proto ? -1 : 1));
}

export function clearRows(sources: OuterSource[]): ClearRow[] {
  const by = new Map<string, ClearRow>();
  for (const s of sources) {
    for (const d of s.destinations) {
      const r = by.get(d.class) ?? {
        class: d.class,
        addresses: [],
        packets: 0,
        ports: [],
        reason: CLEAR_REASON[d.class] ?? (CLEAR_REASON['other'] as string),
        seen_in: [],
      };
      if (!r.addresses.includes(d.address)) r.addresses.push(d.address);
      r.packets += d.packets;
      for (const p of d.ports) if (!r.ports.includes(p)) r.ports.push(p);
      if (!r.seen_in.includes(s.stage)) r.seen_in.push(s.stage);
      by.set(d.class, r);
    }
  }
  const order = ['nym-api', 'nym-gateway', 'nym-client-resolver', 'other'];
  return [...by.values()]
    .sort((a, b) => order.indexOf(a.class) - order.indexOf(b.class))
    .map((r) => ({ ...r, addresses: r.addresses.sort(), ports: r.ports.sort() }));
}

/**
 * Box TCP connections through the tunnel and how many failed to connect
 * (the fresh-connect failure rate, as measured), over the given stages only:
 * the escape suite blackholes the tunnel on purpose, so its timeouts are not
 * mixnet loss. Without stage ranges, every line counts (and `stages` says so).
 */
export function connectFailures(
  lines: FlowLine[],
  ranges: StageRange[],
  stages: readonly string[] = ['agent', 'measure'],
): { connects: number; connect_timeouts: number; stages: string[] } {
  const use = ranges.filter((r) => stages.includes(r.stage));
  const inStage = (l: FlowLine) => (ranges.length === 0 ? true : use.some((r) => l.seq >= r.from && l.seq <= r.to));
  const tcp = lines.filter((l) => l.proto === 'tcp' && inStage(l) && (l.verdict === 'tunnelled' || l.reason === 'connect_timeout'));
  return {
    connects: tcp.length,
    connect_timeouts: tcp.filter((l) => l.reason === 'connect_timeout').length,
    stages: ranges.length === 0 ? ['all lines (no stage ranges)'] : use.map((r) => r.stage),
  };
}
