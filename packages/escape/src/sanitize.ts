// No real address of this machine in any written file. Every IPv4 and IPv6
// address in the text is checked: a direct address (what an echo service
// saw from the control or the guard, unless it is a known Nym exit) and any
// other public address that is not on the allow list (targets, Nym nodes,
// flow-log destinations) becomes 203.0.113.7. No hash is kept.

import { isIPv4, isIPv6 } from 'node:net';

export const DIRECT = '203.0.113.7';

const V4_BLOCKED: Array<[number, number]> = [
  [0x00000000, 8],
  [0x0a000000, 8],
  [0x64400000, 10],
  [0x7f000000, 8],
  [0xa9fe0000, 16],
  [0xac100000, 12],
  [0xc0000000, 24],
  [0xc0000200, 24],
  [0xc0586300, 24],
  [0xc0a80000, 16],
  [0xc6120000, 15],
  [0xc6336400, 24],
  [0xcb007100, 24],
  [0xe0000000, 4],
  [0xf0000000, 4],
];

function v4num(ip: string): number {
  return ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
}

/** A routable address on the internet (not private, loopback, link-local, documentation, multicast). */
export function isPublic(ip: string): boolean {
  if (isIPv4(ip)) {
    const n = v4num(ip);
    return !V4_BLOCKED.some(([net, bits]) => Math.floor(n / 2 ** (32 - bits)) === Math.floor(net / 2 ** (32 - bits)));
  }
  if (isIPv6(ip)) {
    const l = ip.toLowerCase();
    if (l === '::' || l === '::1') return false;
    if (l.startsWith('::ffff:')) return isPublic(l.slice(7));
    if (/^fe[89ab]/.test(l) || /^f[cd]/.test(l) || l.startsWith('ff') || l.startsWith('2001:db8')) return false;
    return true;
  }
  return false;
}

const V4 = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)/g;
const V6 = /(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])/g;

export interface ScrubContext {
  /** Public addresses that may stay (targets, Nym nodes, flow-log destinations). */
  allow: Set<string>;
  /** Addresses that are this machine's, whatever else they are. */
  direct: Set<string>;
}

function replace(ip: string, ctx: ScrubContext): string {
  if (ctx.direct.has(ip)) return DIRECT;
  if (!isPublic(ip)) return ip;
  return ctx.allow.has(ip) ? ip : DIRECT;
}

/** The text with every direct or unknown public address replaced by 203.0.113.7. */
export function sanitize(text: string, ctx: ScrubContext): string {
  return text
    .replace(V4, (m) => (isIPv4(m) ? replace(m, ctx) : m))
    .replace(V6, (m) => {
      if (!isIPv6(m)) return m;
      // `addr:port`, as Node writes an IPv6 destination: judge the address.
      const cut = m.lastIndexOf(':');
      const head = m.slice(0, cut);
      if (/^\d{1,5}$/.test(m.slice(cut + 1)) && isIPv6(head) && ctx.allow.has(head) && !ctx.direct.has(head)) return m;
      return replace(m, ctx);
    });
}

/** Every IP address that appears in `text`. */
export function addressesIn(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.match(V4) ?? []) if (isIPv4(m)) out.add(m);
  for (const m of text.match(V6) ?? []) if (isIPv6(m)) out.add(m);
  return [...out];
}
