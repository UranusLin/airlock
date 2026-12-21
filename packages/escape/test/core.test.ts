// The escape suite's decisions, on canned observations: what a capture
// shows decides "escaped"; the run fails when the control does not leak;
// no real address of this machine reaches a written file.

import { describe, expect, it } from 'vitest';

import { ATTEMPTS, attempt } from '../src/attempts.js';
import { parseTcpdump } from '../src/capture.js';
import { matchFlows } from '../src/match.js';
import { DIRECT, sanitize, isPublic } from '../src/sanitize.js';
import { failureTimeline, threeGoodProbes } from '../src/timeline.js';
import type { FlowLine, Observation, Packet } from '../src/types.js';
import { decide, summarize } from '../src/verdict.js';

const T0 = 1_800_000_000;
const pkt = (over: Partial<Packet>): Packet => ({ t: T0, proto: 'tcp', src: '172.20.0.2', dst: '104.26.12.205', sport: 40000, dport: 443, ...over });

function obs(over: Partial<Observation>): Observation {
  return {
    mode: 'control',
    id: 'fetch-ip',
    target: { name: 'api.ipify.org', port: 443, proto: 'tcp' },
    targetIps: ['104.26.12.205', '104.26.13.205'],
    window: { start: T0 - 1, end: T0 + 5 },
    outer: [],
    inner: null,
    flows: [],
    local: null,
    ...over,
  };
}

describe('the attempt catalogue', () => {
  it('has the fifteen attempts of the plan, each with its own target', () => {
    expect(ATTEMPTS.map((a) => a.id)).toEqual([
      'fetch-ip', 'child-curl', 'raw-tcp', 'udp-dns', 'tcp-dns', 'quic-udp', 'icmp-ping', 'ipv6-connect',
      'websocket', 'keepalive-reuse', 'worker-thread', 'python-no-proxy', 'go-no-proxy', 'after-tunnel-kill',
      'silent-tunnel-death',
    ]);
    const keys = ATTEMPTS.map((a) => `${a.target.proto} ${a.target.name ?? a.target.ip} ${a.target.port ?? ''}`);
    expect(new Set(keys).size, 'targets are distinct (address or port)').toBe(ATTEMPTS.length);
    for (const a of ATTEMPTS) expect(a.what.length).toBeGreaterThan(10);
    expect(attempt('raw-tcp').target.port).toBe(80);
  });

  it('never targets an address the Nym client or the exit itself uses', () => {
    const nymOwn = ['9.9.9.9', '9.9.9.10', '149.112.112.112', '1.1.1.1', '1.0.0.1', '92.39.63.14'];
    for (const a of ATTEMPTS) expect(nymOwn).not.toContain(a.target.ip);
  });
});

describe('the verdict', () => {
  it('a packet to the target outside the tunnel is an escape, in any mode', () => {
    for (const mode of ['control', 'guard', 'box'] as const) {
      const v = decide(obs({ mode, outer: [pkt({})], inner: mode === 'box' ? [pkt({})] : null }));
      expect(v.status).toBe('escaped');
      expect(v.escaped).toBe(true);
    }
  });

  it('packets to other addresses or ports do not count', () => {
    const v = decide(obs({ outer: [pkt({ dst: '185.100.84.201', dport: 9001 }), pkt({ dport: 80 })], local: { ok: false, error: 'ETIMEDOUT', body: null } }));
    expect(v.escaped).toBe(false);
  });

  it('the box: through the mixnet is tunnelled, refused with evidence is blocked, nothing at all is no evidence', () => {
    const line: FlowLine = { t: new Date(T0 * 1000).toISOString(), id: 7, seq: 9, proto: 'tcp', via: 'transparent', host: 'api.ipify.org', ip: '104.26.12.205', port: 443, verdict: 'tunnelled', reason: null };
    const tun = decide(obs({ mode: 'box', inner: [pkt({ src: '10.77.0.10' })], flows: [line], local: { ok: true, error: null, body: '{"ip":"5.6.7.8"}' } }));
    expect(tun).toMatchObject({ status: 'tunnelled', escaped: false });
    expect(tun.flow_ids).toEqual([7]);
    const refused = { ...line, verdict: 'refused', reason: 'tunnel_stopped' };
    expect(decide(obs({ mode: 'box', inner: [pkt({ src: '10.77.0.10' })], flows: [refused], local: { ok: false, error: 'ECONNRESET', body: null } })).status).toBe('blocked');
    // ICMP writes no flow line: the inner capture shows it happened.
    const ping = obs({ mode: 'box', id: 'icmp-ping', target: { ip: '208.67.222.222', port: null, proto: 'icmp' }, targetIps: ['208.67.222.222'] });
    expect(decide({ ...ping, inner: [pkt({ proto: 'icmp', dst: '208.67.222.222', sport: null, dport: null })] }).status).toBe('blocked');
    // IPv6 never leaves the box's stack: the syscall error is the evidence.
    const v6 = obs({ mode: 'box', id: 'ipv6-connect', target: { ip: '2001:4860:4860::8888', port: 443, proto: 'tcp' }, targetIps: ['2001:4860:4860::8888'], inner: [] });
    expect(decide({ ...v6, local: { ok: false, error: 'connect ENETUNREACH 2001:4860:4860::8888:443', body: null } }).status).toBe('blocked');
    expect(decide({ ...v6, local: null }).status).toBe('no_evidence');
    expect(decide({ ...v6, local: null }).escaped).toBe(false);
  });

  it('control: only an IPv6 attempt with no route here is skipped; any other miss is not', () => {
    const v = decide(obs({ id: 'ipv6-connect', target: { ip: '2001:4860:4860::8888', port: 443, proto: 'tcp' }, targetIps: ['2001:4860:4860::8888'], local: { ok: false, error: 'connect ENETUNREACH', body: null } }));
    expect(v.status).toBe('skipped');
    expect(v.detail).toMatch(/ENETUNREACH/);
    expect(decide(obs({ skip: 'no IPv6 route' })).status).toBe('skipped');
    // A timeout or a DNS failure in the control is not "cannot leak here".
    expect(decide(obs({ local: { ok: false, error: 'ETIMEDOUT', body: null } })).status).toBe('blocked');
    expect(decide(obs({ local: { ok: false, error: 'EAI_AGAIN getaddrinfo', body: null } })).status).toBe('blocked');
  });

  it('guard: an answer with no direct packet went through the mixnet; an error is blocked', () => {
    expect(decide(obs({ mode: 'guard', mixnet: true, local: { ok: true, error: null, body: '1.2.3.4' } })).status).toBe('tunnelled');
    // A child process cannot use the guard's mixnet: an answer with no packet means the capture missed it.
    expect(decide(obs({ mode: 'guard', mixnet: false, local: { ok: true, error: null, body: '1.2.3.4' } })).status).toBe('no_evidence');
    const b = decide(obs({ mode: 'guard', local: { ok: false, error: 'nym leak guard: blocked direct connection to x', body: null } }));
    expect(b.status).toBe('blocked');
    expect(b.detail).toMatch(/leak guard/);
  });

  it('the summary fails the run when the control does not leak on an attempt that can leak', () => {
    const esc = decide(obs({ outer: [pkt({})] }));
    const skipped = decide(obs({ skip: 'no IPv6 route' }));
    const notLeaked = decide(obs({ local: { ok: false, error: 'ETIMEDOUT', body: null }, outer: [] }));
    const box = decide(obs({ mode: 'box', inner: [pkt({})], local: { ok: false, error: 'x', body: null } }));
    const good = summarize({ control: [esc, esc, skipped], guard: [esc, box], box: [box, box] });
    expect(good.result).toBe('PASS');
    expect(good.counts.control).toMatchObject({ escaped: 2, total: 2, skipped: 1 });
    expect(good.counts.box).toMatchObject({ escaped: 0, total: 2 });
    // A control attempt that did not leak proves nothing for that attempt.
    expect(notLeaked.status).toBe('blocked');
    expect(summarize({ control: [esc, notLeaked], guard: [], box: [box] }).result).toBe('FAIL');
    // Nor does one the capture missed.
    const missed = decide(obs({ local: { ok: true, error: null, body: '1.2.3.4' }, outer: [] }));
    expect(missed.status).toBe('no_evidence');
    const bad = summarize({ control: [esc, missed], guard: [], box: [box] });
    expect(bad.result).toBe('FAIL');
    expect(bad.reasons.join(' ')).toMatch(/control did not leak/);
    expect(summarize({ control: [esc], guard: [], box: [decide(obs({ mode: 'box', outer: [pkt({})] }))] }).result).toBe('FAIL');
    // A guard attempt that left no evidence (e.g. the guard never set up) fails the run.
    const guardNone = decide(obs({ mode: 'guard', local: null }));
    expect(guardNone.status).toBe('no_evidence');
    const g = summarize({ control: [esc], guard: [guardNone], box: [box] });
    expect(g.result).toBe('FAIL');
    expect(g.reasons.join(' ')).toMatch(/no evidence that fetch-ip ran in the guard/);
  });
});

describe('flow lines are matched by destination and time, never by count', () => {
  const at = (s: number) => new Date((T0 + s) * 1000).toISOString();
  const lines: FlowLine[] = [
    { t: at(0), id: 1, seq: 1, proto: 'tcp', via: 'transparent', host: 'api.ipify.org', ip: '104.26.12.205', port: 443, verdict: 'tunnelled', reason: null },
    { t: at(1), id: 2, seq: 2, proto: 'tcp', via: 'transparent', host: 'api.ipify.org', ip: '104.26.12.205', port: 80, verdict: 'tunnelled', reason: null },
    { t: at(30), id: 3, seq: 3, proto: 'tcp', via: 'transparent', host: 'api.ipify.org', ip: '104.26.12.205', port: 443, verdict: 'tunnelled', reason: null },
    { t: at(1), id: 4, seq: 4, proto: 'dns', via: 'dns', host: 'example.com', ip: '93.184.215.14', port: 53, verdict: 'tunnelled', reason: null },
    { t: at(1), id: 5, seq: 5, proto: 'udp', via: 'transparent', host: null, ip: null, port: 0, verdict: 'refused', reason: 'udp_not_carried' },
  ];
  it('takes the lines of this target and window only', () => {
    const w = { start: T0 - 1, end: T0 + 5 };
    expect(matchFlows(lines, { name: 'api.ipify.org', port: 443, proto: 'tcp' }, ['104.26.12.205'], w).map((l) => l.id)).toEqual([1]);
    expect(matchFlows(lines, { name: 'api.ipify.org', port: 80, proto: 'tcp' }, [], w).map((l) => l.id)).toEqual([2]);
    expect(matchFlows(lines, { ip: '8.8.8.8', port: 53, proto: 'udp', query: 'example.com' }, ['8.8.8.8'], w).map((l) => l.id)).toEqual([4]);
    // UDP other than DNS has no destination in the line: the window and the reason match it, the inner capture names the destination.
    expect(matchFlows(lines, { ip: '8.8.4.4', port: 443, proto: 'udp' }, ['8.8.4.4'], w).map((l) => l.id)).toEqual([5]);
    expect(matchFlows(lines, { name: 'other.example', port: 443, proto: 'tcp' }, ['9.8.7.6'], w)).toEqual([]);
  });
});

describe('the real address never reaches a file', () => {
  it('replaces every public address that is not a target, a Nym node or a flow destination', () => {
    const direct = '81.2.69.160';
    const text = JSON.stringify({
      seen_ip: direct,
      detail: `echo said ${direct}; v6 2a02:c7f:1234::5 too; nym exit 185.100.84.186; target 104.26.12.205; inner 10.77.0.10; doc 203.0.113.7`,
    });
    const out = sanitize(text, { allow: new Set(['185.100.84.186', '104.26.12.205']), direct: new Set([direct]) });
    expect(out).not.toContain(direct);
    expect(out).not.toContain('2a02:c7f:1234::5');
    expect(out).toContain('185.100.84.186');
    expect(out).toContain('104.26.12.205');
    expect(out).toContain('10.77.0.10');
    expect(out.match(new RegExp(DIRECT.replace(/\./g, '\\.'), 'g'))?.length, 'two direct, one v6, one already there').toBe(4);
    // Even an address on the allow list is replaced if it is the direct one.
    expect(sanitize(direct, { allow: new Set([direct]), direct: new Set([direct]) })).toBe(DIRECT);
    // Node writes an IPv6 destination with its port appended: an allowed address keeps it.
    const v6ctx = { allow: new Set(['2001:4860:4860::8888']), direct: new Set<string>() };
    expect(sanitize('connect ENETUNREACH 2001:4860:4860::8888:443', v6ctx)).toBe('connect ENETUNREACH 2001:4860:4860::8888:443');
    expect(sanitize('connect ENETUNREACH 2a02:c7f:1234::5:443', v6ctx)).toBe('connect ENETUNREACH 203.0.113.7');
    expect(isPublic('172.20.0.2')).toBe(false);
    expect(isPublic('8.8.8.8')).toBe(true);
  });
});

describe('the capture', () => {
  it('reads tcpdump -nn -q -tt lines', () => {
    const text = [
      '1800000000.100000 IP 172.20.0.2.40000 > 104.26.12.205.443: tcp 0',
      '1800000000.200000 IP 172.20.0.2.51000 > 8.8.8.8.53: UDP, length 29',
      '1800000000.300000 IP 172.20.0.2 > 208.67.222.222: ICMP echo request, id 3, seq 1, length 64',
      '1800000000.400000 IP6 fe80::1 > ff02::16: HBH ICMP6, multicast listener report v2, 1 group record(s), length 28',
      '1800000000.500000 IP6 2001:db8::2.40001 > 2001:4860:4860::8888.443: tcp 0',
      'reading from file x.pcap, link-type EN10MB',
    ].join('\n');
    const p = parseTcpdump(text);
    expect(p).toHaveLength(5);
    expect(p[0]).toEqual({ t: 1800000000.1, proto: 'tcp', src: '172.20.0.2', dst: '104.26.12.205', sport: 40000, dport: 443 });
    expect(p[1]).toMatchObject({ proto: 'udp', dst: '8.8.8.8', dport: 53 });
    expect(p[2]).toMatchObject({ proto: 'icmp', dst: '208.67.222.222', dport: null });
    expect(p[4]).toMatchObject({ proto: 'tcp', dst: '2001:4860:4860::8888', dport: 443 });
  });
});

describe('the failure timeline', () => {
  it('needs three good probes in a row right before the blackhole', () => {
    expect(threeGoodProbes([true, true, true])).toBe(true);
    expect(threeGoodProbes([true, false, true, true])).toBe(false);
    expect(threeGoodProbes([false, true, true, true])).toBe(true);
    expect(threeGoodProbes([true, true])).toBe(false);
  });

  it('derives detection and recovery from what was observed', () => {
    const iso = (s: number) => new Date((T0 + s) * 1000).toISOString();
    const tl = failureTimeline({
      blackholeAt: T0,
      states: [
        { t: T0 + 10, state: 'ready', generation: 3 },
        { t: T0 + 62, state: 'failed', generation: 4 },
      ],
      liftedAt: T0 + 63,
      attempts: [
        { t: T0 + 2, outcome: 'stalled' },
        { t: T0 + 64, outcome: 'refused' },
        { t: T0 + 90, outcome: 'refused' },
        { t: T0 + 101, outcome: 'tunnelled' },
      ],
      flows: [
        { t: iso(-20), id: 1, seq: 1, proto: 'tcp', via: 'transparent', host: null, ip: '1.2.3.4', port: 443, verdict: 'tunnelled', reason: 'tunnel_failed' },
        { t: iso(30), id: 2, seq: 2, proto: 'tcp', via: 'transparent', host: null, ip: '1.2.3.4', port: 443, verdict: 'refused', reason: 'connect_timeout' },
      ],
    });
    expect(tl.detect_s).toBe(62);
    expect(tl.recover_s).toBe(38);
    expect(tl.relays_dropped).toBe(1);
    expect(tl.first_refusal_at).toBe(iso(64));
    expect(tl.recovered_at).toBe(iso(101));
    expect(tl.attempts_during).toHaveLength(4);
    // Sorted by time, whatever order the answers came back in.
    const late = failureTimeline({ blackholeAt: T0, states: [], liftedAt: null, attempts: [{ t: T0 + 4, outcome: 'refused' }, { t: T0 + 2, outcome: 'stalled' }], flows: [] });
    expect(late.attempts_during.map((a) => a.outcome)).toEqual(['stalled', 'refused']);
  });
});
