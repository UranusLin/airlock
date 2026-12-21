// Every destination seen on exit's outer interface during a box run, with a
// class (plan, "Rulings after Task 5 review" (5)): exit's own clearnet flows
// are the Nym API, the entry gateways and the Nym client's own resolver
// lookups. Anything else is `other`, and any `other` fails the run.
//
// Where the lists come from (the crates exit is built with):
// - Nym API hosts: nym-network-defaults 4.0.0, src/mainnet.rs, `NYM_APIS`
//   (each url's host and its front hosts) and `CONTRACT_ATTESTATION_SOURCES`.
//   Their addresses are resolved on the host at the start and the end of the
//   run. The same `NYM_APIS` list is what exit's own directory read uses when
//   it pins an identity's exit (`nym_http_api_client::ClientBuilder::
//   new_with_fronted_urls(NymNetworkDetails::new_mainnet().nym_api_urls())`,
//   crates/airlock-exit/src/tunnel.rs `directory_exits`). That client may
//   also connect to the static fallback addresses of src/mainnet.rs
//   `dns::default_static_addrs()` when its own lookup fails or pre-resolves:
//   those are known too (NYM_API_STATIC), by host.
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

/**
 * nym-network-defaults 4.0.0, src/mainnet.rs `dns::default_static_addrs()`,
 * for the hosts in NYM_API_HOSTS (the http client's static fallback table).
 */
export const NYM_API_STATIC: Readonly<Record<string, readonly string[]>> = {
  'validator.nymtech.net': ['92.39.63.14'],
  'cdn1.media-platform.net': ['172.104.178.252'],
  'nym-frontdoor.global.ssl.fastly.net': ['151.101.193.194', '151.101.129.194', '151.101.1.194', '151.101.65.194'],
  'fastly-support.global.ssl.fastly.net': ['151.101.193.194', '151.101.129.194', '151.101.1.194', '151.101.65.194'],
  'yelp.global.ssl.fastly.net': ['151.101.193.194', '151.101.129.194', '151.101.1.194', '151.101.65.194'],
  'pypi.global.ssl.fastly.net': ['199.232.65.194', '151.101.65.194'],
  'nym-frontdoor.vercel.app': ['64.29.17.195', '216.198.79.195'],
  'vercel.app': ['64.29.17.195', '216.198.79.195'],
  'vercel.com': ['198.169.2.129', '198.169.1.193'],
};

/** The NYM_API_STATIC hosts an address is listed for. */
export function staticHostsOf(address: string): string[] {
  return Object.entries(NYM_API_STATIC)
    .filter(([, ips]) => ips.includes(address))
    .map(([h]) => h)
    .sort();
}

export const NYM_CLIENT_RESOLVERS = {
  ips: ['9.9.9.9', '149.112.112.112', '2620:fe::fe', '2620:fe::9', '1.1.1.1', '1.0.0.1', '2606:4700:4700::1111', '2606:4700:4700::1001'],
  ports: [443, 853],
} as const;

/**
 * Names in NYM_API_HOSTS that are shared hosting (a CDN or a hosting
 * platform serving many sites): an address resolved from one of them may
 * also serve sites that are not Nym's, so a packet to it is classed by
 * address only (plan, "Rulings after the review of Tasks 5b to 7" (3)).
 */
export function isSharedHost(name: string): boolean {
  return /(^|\.)vercel\.(app|com)$|\.fastly\.net$|(^|\.)media-platform\.net$/.test(name);
}

export interface Known {
  /** Addresses of Nym nodes (the API's directory). */
  gateways: Set<string>;
  /** Addresses of the Nym API hosts. */
  api: Set<string>;
  /** Which Nym API host names each address was resolved from (recorded from the review of Tasks 5b to 7 on). */
  apiNames?: Map<string, string[]>;
}

export interface OuterDestination {
  address: string;
  class: DestClass;
  packets: number;
  /** `proto/port` on the remote side. */
  ports: string[];
  /** How the class was found: the Nym API's node directory, the resolved name of a Nym API host, or the Nym client's resolver list (and port). */
  identified_by?: string;
  /** The address is known only as one a shared-hosting name resolved to (or the name was not recorded): listed in the report's Limits. */
  shared_hosting?: boolean;
}

export interface OuterDestinations {
  destinations: OuterDestination[];
  by_class: Record<DestClass, number>;
  /** The addresses classed `other` (the run fails if there is any). */
  other: string[];
  /** The addresses identified only by a shared-hosting address (see `shared_hosting`). Optional: absent in files written before the review of Tasks 5b to 7. */
  shared_hosting?: string[];
}

function classOf(address: string, ports: Set<number | null>, k: Known): { class: DestClass; identified_by: string; shared_hosting: boolean } {
  const portText = [...ports]
    .map((p) => (p === null ? 'no port' : String(p)))
    .sort()
    .join(', ');
  if (k.api.has(address)) {
    const names = k.apiNames?.get(address);
    if (!names || names.length === 0) {
      return {
        class: 'nym-api',
        identified_by: `an address resolved on the host from the Nym API host list (which host it came from was not recorded in this run; the list includes shared CDN names); port ${portText}`,
        shared_hosting: true,
      };
    }
    return {
      class: 'nym-api',
      identified_by: `resolved on the host from the Nym API host name ${names.join(', ')}; port ${portText}`,
      shared_hosting: names.every(isSharedHost),
    };
  }
  if (k.gateways.has(address))
    return { class: 'nym-gateway', identified_by: `an address in the Nym API's node directory; port ${portText}`, shared_hosting: false };
  const fixed = staticHostsOf(address);
  if (fixed.length > 0) {
    return {
      class: 'nym-api',
      identified_by: `a static fallback address of nym-network-defaults 4.0.0 for the Nym API host name ${fixed.join(', ')}; port ${portText}`,
      shared_hosting: fixed.every(isSharedHost),
    };
  }
  const resolverPorts: readonly number[] = NYM_CLIENT_RESOLVERS.ports;
  if ((NYM_CLIENT_RESOLVERS.ips as readonly string[]).includes(address) && [...ports].every((p) => p !== null && resolverPorts.includes(p))) {
    return {
      class: 'nym-client-resolver',
      identified_by: `in the Nym client's own resolver list, on its ports 443/853; port ${portText}`,
      shared_hosting: false,
    };
  }
  return { class: 'other', identified_by: `none of the lists; port ${portText}`, shared_hosting: false };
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
    .map(([address, e]) => {
      const c = classOf(address, e.nums, k);
      return { address, class: c.class, packets: e.packets, ports: [...e.ports].sort(), identified_by: c.identified_by, shared_hosting: c.shared_hosting };
    })
    .sort((a, b) => b.packets - a.packets || (a.address < b.address ? -1 : a.address > b.address ? 1 : 0));
  const by_class: Record<DestClass, number> = { 'nym-gateway': 0, 'nym-api': 0, 'nym-client-resolver': 0, other: 0 };
  for (const d of destinations) by_class[d.class]++;
  return {
    destinations,
    by_class,
    other: destinations.filter((d) => d.class === 'other').map((d) => d.address),
    shared_hosting: destinations.filter((d) => d.shared_hosting).map((d) => d.address),
  };
}

export function outerDestinations(packets: Packet[], exitAddress: string, k: Known): OuterDestinations {
  return classifyOuter(aggregateOuter(packets, exitAddress), k);
}
