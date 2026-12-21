// Every destination seen on exit's outer interface during a box run, with a
// class (plan, "Rulings after Task 5 review" (5)): exit's own clearnet flows
// are the Nym API, the entry gateways and the Nym client's own resolver
// lookups. Anything else is `other`, and any `other` fails the run.
//
// Where the lists come from (the crates exit is built with):
// - Nym API hosts: nym-network-defaults 4.0.0, src/mainnet.rs, `NYM_APIS`
//   (each url's host and its front hosts) and `CONTRACT_ATTESTATION_SOURCES`.
//   Their addresses are resolved on the host at the start and the end of the
//   run.
// - Nym client resolvers: nym-http-api-client 4.0.0, src/dns/mod.rs,
//   `default_nameserver_group()` = hickory-resolver 0.26.4's QUAD9 and
//   CLOUDFLARE groups over TLS (853) and HTTPS (443).
// - Gateways: every address in the Nym API's node directory
//   (`/api/v1/nym-nodes/described`), fetched on the host.

import type { Packet } from './types.js';

export type DestClass = 'nym-gateway' | 'nym-api' | 'nym-client-resolver' | 'other';

export const NYM_API_HOSTS: readonly string[] = [
  'validator.nymtech.net',
  'cdn1.media-platform.net',
  'nym-frontdoor.global.ssl.fastly.net',
  'fastly-support.global.ssl.fastly.net',
  'yelp.global.ssl.fastly.net',
  'pypi.global.ssl.fastly.net',
  'nym-frontdoor.vercel.app',
  'vercel.app',
  'vercel.com',
  'nym-api-signer-1.nymtech.net',
  'nym-api-signer-2.nymtech.net',
];

export const NYM_CLIENT_RESOLVERS = {
  ips: ['9.9.9.9', '149.112.112.112', '2620:fe::fe', '2620:fe::9', '1.1.1.1', '1.0.0.1', '2606:4700:4700::1111', '2606:4700:4700::1001'],
  ports: [443, 853],
} as const;

export interface Known {
  /** Addresses of Nym nodes (the API's directory). */
  gateways: Set<string>;
  /** Addresses of the Nym API hosts. */
  api: Set<string>;
}

export interface OuterDestination {
  address: string;
  class: DestClass;
  packets: number;
  /** `proto/port` on the remote side. */
  ports: string[];
}

export interface OuterDestinations {
  destinations: OuterDestination[];
  by_class: Record<DestClass, number>;
  /** The addresses classed `other` (the run fails if there is any). */
  other: string[];
}

function classOf(address: string, ports: Set<number | null>, k: Known): DestClass {
  if (k.api.has(address)) return 'nym-api';
  if (k.gateways.has(address)) return 'nym-gateway';
  const resolverPorts: readonly number[] = NYM_CLIENT_RESOLVERS.ports;
  if ((NYM_CLIENT_RESOLVERS.ips as readonly string[]).includes(address) && [...ports].every((p) => p !== null && resolverPorts.includes(p))) {
    return 'nym-client-resolver';
  }
  return 'other';
}

/** Packets on the outer interface, counted per remote address, protocol and remote port (what observations.json keeps). */
export interface OuterTraffic {
  remote: string;
  proto: Packet['proto'];
  port: number | null;
  packets: number;
}

/** Counts the outer capture per remote endpoint (the side that is not exit's own address). */
export function aggregateOuter(packets: Packet[], exitAddress: string): OuterTraffic[] {
  const by = new Map<string, OuterTraffic>();
  for (const p of packets) {
    const inbound = p.dst === exitAddress;
    const remote = inbound ? p.src : p.dst;
    const port = inbound ? p.sport : p.dport;
    const key = `${remote} ${p.proto} ${port}`;
    const e = by.get(key) ?? { remote, proto: p.proto, port, packets: 0 };
    e.packets++;
    by.set(key, e);
  }
  return [...by.values()].sort((a, b) => (a.remote < b.remote ? -1 : a.remote > b.remote ? 1 : b.packets - a.packets));
}

/** One line per remote address, classed. */
export function classifyOuter(traffic: OuterTraffic[], k: Known): OuterDestinations {
  const by = new Map<string, { packets: number; ports: Set<string>; nums: Set<number | null> }>();
  for (const t of traffic) {
    const e = by.get(t.remote) ?? { packets: 0, ports: new Set<string>(), nums: new Set<number | null>() };
    e.packets += t.packets;
    e.ports.add(t.port === null ? t.proto : `${t.proto}/${t.port}`);
    e.nums.add(t.port);
    by.set(t.remote, e);
  }
  const destinations: OuterDestination[] = [...by.entries()]
    .map(([address, e]) => ({ address, class: classOf(address, e.nums, k), packets: e.packets, ports: [...e.ports].sort() }))
    .sort((a, b) => b.packets - a.packets || (a.address < b.address ? -1 : a.address > b.address ? 1 : 0));
  const by_class: Record<DestClass, number> = { 'nym-gateway': 0, 'nym-api': 0, 'nym-client-resolver': 0, other: 0 };
  for (const d of destinations) by_class[d.class]++;
  return { destinations, by_class, other: destinations.filter((d) => d.class === 'other').map((d) => d.address) };
}

export function outerDestinations(packets: Packet[], exitAddress: string, k: Known): OuterDestinations {
  return classifyOuter(aggregateOuter(packets, exitAddress), k);
}
