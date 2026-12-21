// Reading packet captures: `tcpdump -nn -q -tt -r <file>` text.

import type { Packet } from './types.js';

const LINE = /^(\d+\.\d+) (IP6?) (\S+) > (\S+): (.*)$/;

function endpoint(s: string, v6: boolean): { ip: string; port: number | null } {
  const dot = s.lastIndexOf('.');
  if (v6) {
    if (dot > 0 && /^\d+$/.test(s.slice(dot + 1)) && s.slice(0, dot).includes(':')) {
      return { ip: s.slice(0, dot), port: Number(s.slice(dot + 1)) };
    }
    return { ip: s, port: null };
  }
  const parts = s.split('.');
  if (parts.length === 5) return { ip: parts.slice(0, 4).join('.'), port: Number(parts[4]) };
  return { ip: s, port: null };
}

export function parseTcpdump(text: string): Packet[] {
  const out: Packet[] = [];
  for (const line of text.split('\n')) {
    const m = LINE.exec(line.trim());
    if (!m) continue;
    const [, t, fam, a, b, rest] = m as unknown as [string, string, string, string, string, string];
    const v6 = fam === 'IP6';
    const src = endpoint(a, v6);
    const dst = endpoint(b, v6);
    let proto: Packet['proto'] = 'other';
    if (/^tcp\b/.test(rest)) proto = 'tcp';
    else if (/ICMP/.test(rest)) proto = 'icmp';
    else if (/^UDP\b/.test(rest) || dst.port !== null) proto = 'udp';
    out.push({ t: Number(t), proto, src: src.ip, dst: dst.ip, sport: src.port, dport: dst.port });
  }
  return out;
}
