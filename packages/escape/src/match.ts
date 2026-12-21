// Flow-log lines belong to an attempt by destination and time window, never
// by count: attempts are spaced, each has its own target, and only the
// lines naming that target (address, name, port, or the DNS name asked)
// within the attempt's window are taken.

import type { FlowLine, Target } from './types.js';

const SLACK_BEFORE_S = 1;
const SLACK_AFTER_S = 3;

export function matchFlows(lines: FlowLine[], target: Target, ips: string[], window: { start: number; end: number }): FlowLine[] {
  return lines.filter((l) => {
    const t = Date.parse(l.t) / 1000;
    if (!(t >= window.start - SLACK_BEFORE_S && t <= window.end + SLACK_AFTER_S)) return false;
    if (target.query) return l.proto === 'dns' && l.host === target.query;
    if (target.proto === 'udp') return l.proto === 'udp' && l.reason === 'udp_not_carried';
    if (target.proto === 'icmp') return false;
    if (l.proto !== 'tcp' || l.port !== target.port) return false;
    return (l.ip !== null && (ips.includes(l.ip) || l.ip === target.ip)) || (target.name !== undefined && l.host === target.name);
  });
}
