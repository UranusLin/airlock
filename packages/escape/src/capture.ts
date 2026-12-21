// Reading packet captures: `tcpdump -nn -q -tt -r <file>` text.

import type { CaptureStatus, Packet } from './types.js';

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

/** The status of a capture read back with `tcpdump -r`: ok only if tcpdump exited 0 and read at least one packet. */
export function captureStatus(readExit: number | null, packets: number, stderr = ''): CaptureStatus {
  const tail = stderr
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !/^reading from file/.test(l))
    .slice(-2)
    .join(' | ')
    .slice(0, 300);
  let error: string | null = null;
  if (readExit === null) error = 'not read back (interrupted)';
  else if (readExit !== 0) error = `tcpdump -r exit ${readExit}${tail ? `: ${tail}` : ''}`;
  else if (packets === 0) error = 'no packet in the capture';
  return { read_exit: readExit, packets, ok: error === null, error };
}
