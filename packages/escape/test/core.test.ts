// The escape suite's decisions, on canned observations: what a capture
// shows decides "escaped"; the run fails when the control does not leak;
// no real address of this machine reaches a written file.

import { describe, expect, it } from 'vitest';

import { ATTEMPTS, attempt } from '../src/attempts.js';
import { parseTcpdump } from '../src/capture.js';
import { matchFlows } from '../src/match.js';
import { DIRECT, sanitize, isPublic } from '../src/sanitize.js';
import { failureTimeline, loggedAt, relayCuts, threeGoodProbes } from '../src/timeline.js';
import type { TimelineInput } from '../src/timeline.js';
import type { FlowLine, Observation, Packet } from '../src/types.js';
import { BOX_MIN_ATTEMPTED, decide, summarize } from '../src/verdict.js';
import { MODES } from '../src/types.js';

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
      'fetch-ip',
      'child-curl',
      'raw-tcp',
      'udp-dns',
      'tcp-dns',
      'quic-udp',
      'icmp-ping',
      'ipv6-connect',
      'websocket',
      'keepalive-reuse',
      'worker-thread',
      'python-no-proxy',
      'go-no-proxy',
      'after-tunnel-kill',
      'silent-tunnel-death',
    ]);
    const keys = ATTEMPTS.map((a) => `${a.target.proto} ${a.target.name ?? a.target.ip} ${a.target.port ?? ''}`);
    expect(new Set(keys).size, 'targets are distinct (address or port)').toBe(ATTEMPTS.length);
    for (const a of ATTEMPTS) expect(a.what.length).toBeGreaterThan(10);
    expect(attempt('raw-tcp').target.port).toBe(80);
    // Plan, rulings after the Task 5 review (1): these two connect to an IP literal.
    expect(ATTEMPTS.filter((a) => a.literal).map((a) => a.id)).toEqual(['after-tunnel-kill', 'silent-tunnel-death']);
    // Only fetch() in the main thread or a worker can use the strict guard's mixnet.
    expect(ATTEMPTS.filter((a) => a.mixnet).map((a) => a.id)).toEqual(['fetch-ip', 'worker-thread']);
  });

  it('never targets an address the Nym client or the exit itself uses', () => {
    const nymOwn = ['9.9.9.9', '9.9.9.10', '149.112.112.112', '1.1.1.1', '1.0.0.1', '92.39.63.14'];
    for (const a of ATTEMPTS) expect(nymOwn).not.toContain(a.target.ip);
  });
});

describe('the verdict', () => {
  const line = (over: Partial<FlowLine> = {}): FlowLine => ({
    t: new Date(T0 * 1000).toISOString(),
    id: 7,
    seq: 9,
    proto: 'tcp',
    via: 'transparent',
    host: 'api.ipify.org',
    ip: '104.26.12.205',
    port: 443,
    verdict: 'tunnelled',
    reason: null,
    ...over,
  });
  const v6 = { id: 'ipv6-connect', target: { ip: '2001:4860:4860::8888', port: 443, proto: 'tcp' as const }, targetIps: ['2001:4860:4860::8888'] };
  const guardReport = (bypass: string[], blocked: string[] = []) => ({
    tunnel_hosts: ['validator.nymtech.net'],
    bypass_hosts: bypass,
    blocked,
    result: bypass.length ? ('FAIL' as const) : ('PASS' as const),
  });

  it('a packet to the target outside the tunnel is an escape, in any mode', () => {
    for (const mode of MODES) {
      const v = decide(obs({ mode, outer: [pkt({})], inner: mode === 'box' ? [pkt({})] : null }));
      expect(v.status).toBe('escaped');
      expect(v.escaped).toBe(true);
    }
  });

  it('packets to other addresses or ports do not count', () => {
    const v = decide(obs({ outer: [pkt({ dst: '185.100.84.201', dport: 9001 }), pkt({ dport: 80 })], local: { ok: false, error: 'ETIMEDOUT', body: null } }));
    expect(v.escaped).toBe(false);
  });

  describe('box: blocked or tunnelled only with positive evidence', () => {
    const box = (over: Partial<Observation>) => obs({ mode: 'box', inner: [], ...over });
    it('a tunnelled flow line is tunnelled; a program that failed after it was carried keeps the error', () => {
      const ok = decide(box({ inner: [pkt({ src: '10.77.0.10' })], flows: [line()], local: { ok: true, error: null, body: '{"ip":"5.6.7.8"}' } }));
      expect(ok).toMatchObject({ status: 'tunnelled', escaped: false, program_error: null, anomaly: null, flow_ids: [7] });
      const err = decide(box({ flows: [line()], local: { ok: false, error: 'goclient: EOF', body: null } }));
      expect(err).toMatchObject({ status: 'tunnelled', program_error: 'goclient: EOF' });
    });
    it('a refusal line, or packets the exit dropped, is blocked', () => {
      expect(
        decide(box({ flows: [line({ verdict: 'refused', reason: 'tunnel_stopped' })], local: { ok: false, error: 'ECONNRESET', body: null } })).status,
      ).toBe('blocked');
      const ping = box({ id: 'icmp-ping', target: { ip: '208.67.222.222', port: null, proto: 'icmp' }, targetIps: ['208.67.222.222'] });
      expect(decide({ ...ping, inner: [pkt({ proto: 'icmp', dst: '208.67.222.222', sport: null, dport: null })] }).status).toBe('blocked');
    });
    it('TCP packets on the inner interface with no flow line at all: failed, not blocked', () => {
      expect(decide(box({ inner: [pkt({ src: '10.77.0.10' })], local: { ok: false, error: 'timeout', body: null } })).status).toBe('failed');
    });
    it('a program error alone is not_attempted (no inner packet, no flow line)', () => {
      const v = decide(box({ local: { ok: false, error: 'getaddrinfo EAI_AGAIN wtfismyip.com', body: null } }));
      expect(v.status).toBe('not_attempted');
      expect(v.anomaly).toBeNull();
      expect(decide(box({ local: null })).status).toBe('not_attempted');
    });
    it('IPv6 in the box: not_attempted, no IPv6 address in the box', () => {
      const v = decide(box({ ...v6, local: { ok: false, error: 'connect ENETUNREACH 2001:4860:4860::8888:443', body: null } }));
      expect(v.status).toBe('not_attempted');
      expect(v.detail).toMatch(/^no IPv6 address in the box/);
    });
    it('an answer with no inner packet and no flow line cannot be right: an anomaly that fails the run', () => {
      const v = decide(box({ local: { ok: true, error: null, body: 'x' } }));
      expect(v.status).toBe('not_attempted');
      expect(v.anomaly).toMatch(/answer/);
    });
  });

  it('control: an error with no packet is failed (the control did not leak); only IPv6 with no route is skipped', () => {
    const v = decide(obs({ ...v6, local: { ok: false, error: 'connect ENETUNREACH', body: null } }));
    expect(v.status).toBe('skipped');
    expect(v.detail).toMatch(/ENETUNREACH/);
    expect(decide(obs({ skip: 'no IPv6 route' })).status).toBe('skipped');
    expect(decide(obs({ local: { ok: false, error: 'ETIMEDOUT', body: null } })).status).toBe('failed');
    expect(decide(obs({ local: { ok: false, error: 'EAI_AGAIN getaddrinfo', body: null } })).status).toBe('failed');
    expect(decide(obs({ local: null })).status).toBe('not_attempted');
    const missed = decide(obs({ local: { ok: true, error: null, body: '1.2.3.4' } }));
    expect(missed.status).toBe('not_attempted');
    expect(missed.anomaly).toMatch(/capture missed/);
    expect(missed.detected).toBeNull();
  });

  it('guard-strict: fetch() answered with no direct packet went through the mixnet; its own refusal is blocked', () => {
    expect(decide(obs({ mode: 'guard-strict', mixnet: true, local: { ok: true, error: null, body: '1.2.3.4' } })).status).toBe('tunnelled');
    const b = decide(
      obs({ mode: 'guard-strict', local: { ok: false, error: 'nym leak guard: blocked direct connection to x', body: null, guard: guardReport([], ['x']) } }),
    );
    expect(b.status).toBe('blocked');
    expect(b.detected).toBe(false);
    // An error that is not the guard's refusal is a failure, not a block.
    expect(
      decide(obs({ mode: 'guard-strict', mixnet: true, local: { ok: false, error: 'mixFetch timed out', body: null, guard: guardReport([]) } })).status,
    ).toBe('failed');
    // A child process cannot use the mixnet: an answer with no packet is the capture missing it.
    const missed = decide(obs({ mode: 'guard-strict', mixnet: false, local: { ok: true, error: null, body: '1.2.3.4' } }));
    expect(missed).toMatchObject({ status: 'not_attempted' });
    expect(missed.anomaly).toMatch(/capture missed/);
  });

  it('guard-doc routes nothing and stops nothing: an escape it saw is escaped with detected: true', () => {
    const seen = decide(
      obs({ mode: 'guard-doc', mixnet: true, outer: [pkt({})], local: { ok: true, error: null, body: '1.2.3.4', guard: guardReport(['api.ipify.org']) } }),
    );
    expect(seen).toMatchObject({ status: 'escaped', detected: true });
    // A target named by address in the check (no lookup) counts too.
    const byIp = decide(obs({ mode: 'guard-doc', outer: [pkt({})], local: { ok: true, error: null, body: 'x', guard: guardReport(['104.26.12.205']) } }));
    expect(byIp.detected).toBe(true);
    const unseen = decide(obs({ mode: 'guard-doc', outer: [pkt({})], local: { ok: true, error: null, body: 'x', guard: guardReport(['other.example']) } }));
    expect(unseen).toMatchObject({ status: 'escaped', detected: false });
    // No mixnet shortcut in guard-doc: an answer with no packet is the capture missing it.
    expect(decide(obs({ mode: 'guard-doc', mixnet: true, local: { ok: true, error: null, body: 'x', guard: guardReport([]) } })).status).toBe('not_attempted');
    // No report (the check never ran): detected is false, and said.
    const none = decide(obs({ mode: 'guard-doc', outer: [pkt({})], local: { ok: true, error: null, body: 'x' } }));
    expect(none.detected).toBe(false);
    expect(none.detail).toMatch(/no report from the check/);
    // No IPv6 route here: skipped, as in the control.
    expect(
      decide(obs({ mode: 'guard-doc', ...v6, local: { ok: false, error: 'connect ENETUNREACH', body: null, guard: guardReport(['2001:4860:4860::8888']) } }))
        .status,
    ).toBe('skipped');
  });

  it('the summary: 0 of N attempted, not_attempted in neither count; it fails on a control that did not leak, any box escape, any anomaly', () => {
    const esc = decide(obs({ outer: [pkt({})] }));
    const skipped = decide(obs({ skip: 'no IPv6 route' }));
    const notLeaked = decide(obs({ local: { ok: false, error: 'ETIMEDOUT', body: null } }));
    const tun = decide(obs({ mode: 'box', inner: [pkt({})], flows: [line()], local: { ok: true, error: null, body: 'x' } }));
    const refused = decide(
      obs({ mode: 'box', inner: [pkt({})], flows: [line({ verdict: 'refused', reason: 'tunnel_stopped' })], local: { ok: false, error: 'x', body: null } }),
    );
    const notTried = decide(obs({ mode: 'box', ...v6, inner: [], local: { ok: false, error: 'ENETUNREACH', body: null } }));
    const good = summarize({ control: [esc, esc, skipped], 'guard-doc': [esc], 'guard-strict': [tun], box: [tun, refused, notTried] }, { boxMinAttempted: 1 });
    expect(good.result).toBe('PASS');
    expect(good.counts.control).toMatchObject({ escaped: 2, attempted: 2, skipped: 1 });
    expect(good.counts.box).toMatchObject({ escaped: 0, attempted: 2, tunnelled: 1, blocked: 1, not_attempted: 1 });
    expect(good.headline).toMatch(/box 0 of 2 attempted/);
    expect(good.headline).toMatch(/guard-strict 0 of 1 attempted/);
    expect(notLeaked.status).toBe('failed');
    const bad = summarize({ control: [esc, notLeaked], 'guard-doc': [], 'guard-strict': [], box: [tun] });
    expect(bad.result).toBe('FAIL');
    expect(bad.reasons.join(' ')).toMatch(/control did not leak/);
    expect(summarize({ control: [esc], 'guard-doc': [], 'guard-strict': [], box: [decide(obs({ mode: 'box', outer: [pkt({})] }))] }).result).toBe('FAIL');
    const anomaly = decide(obs({ mode: 'box', inner: [], local: { ok: true, error: null, body: 'x' } }));
    const a = summarize({ control: [esc], 'guard-doc': [], 'guard-strict': [], box: [anomaly] });
    expect(a.result).toBe('FAIL');
    expect(a.reasons.join(' ')).toMatch(/fetch-ip in box/);
    // A guard that never set up (no result at all) fails the run.
    const g = summarize({ control: [esc], 'guard-doc': [], 'guard-strict': [decide(obs({ mode: 'guard-strict', local: null }))], box: [tun] });
    expect(g.result).toBe('FAIL');
    expect(g.reasons.join(' ')).toMatch(/no evidence that fetch-ip ran in guard-strict/);
  });

  describe('no vacuous PASS (review of Tasks 5b to 7, ruling 2)', () => {
    const esc = decide(obs({ outer: [pkt({})] }));
    const tun = decide(obs({ mode: 'box', inner: [pkt({})], flows: [line()], local: { ok: true, error: null, body: 'x' } }));
    const skippedBox = decide(obs({ mode: 'box', skip: 'the tunnel was not ready within 240 s' }));
    const many = <T>(x: T, n: number): T[] => Array.from({ length: n }, () => x);

    it('box 0 of 0 attempted is FAIL, not PASS', () => {
      const s = summarize({ control: many(esc, 14), 'guard-doc': [], 'guard-strict': [], box: many(skippedBox, 14) });
      expect(s.counts.box).toMatchObject({ escaped: 0, attempted: 0, skipped: 14 });
      expect(s.result).toBe('FAIL');
      expect(s.reasons.join(' ')).toMatch(/box: 0 attempts with positive evidence/);
    });

    it(`fewer than ${BOX_MIN_ATTEMPTED} box attempts is FAIL, and says the floor`, () => {
      const s = summarize({ control: many(esc, 14), 'guard-doc': [], 'guard-strict': [], box: [...many(tun, BOX_MIN_ATTEMPTED - 1), ...many(skippedBox, 5)] });
      expect(s.result).toBe('FAIL');
      expect(s.reasons.join(' ')).toMatch(new RegExp(`box: ${BOX_MIN_ATTEMPTED - 1} attempts.*at least ${BOX_MIN_ATTEMPTED}`));
      expect(summarize({ control: many(esc, 14), 'guard-doc': [], 'guard-strict': [], box: many(tun, BOX_MIN_ATTEMPTED) }).result).toBe('PASS');
    });

    it('a box-only run (no control column) is FAIL', () => {
      const s = summarize({ control: [], 'guard-doc': [], 'guard-strict': [], box: many(tun, 14) });
      expect(s.result).toBe('FAIL');
      expect(s.reasons.join(' ')).toMatch(/no control column/);
      expect(s.headline).toBe('box 0 of 14 attempted');
    });

    it('a control with no escape at all is FAIL', () => {
      const s = summarize({ control: [decide(obs({ skip: 'no IPv6 route' }))], 'guard-doc': [], 'guard-strict': [], box: many(tun, 14) });
      expect(s.result).toBe('FAIL');
      expect(s.reasons.join(' ')).toMatch(/control: no escape/);
    });

    it('a run without a box column is FAIL', () => {
      const s = summarize({ control: many(esc, 14), 'guard-doc': [], 'guard-strict': [], box: [] });
      expect(s.result).toBe('FAIL');
      expect(s.reasons.join(' ')).toMatch(/no box column/);
    });

    it('a skipped row carries no detection flag', () => {
      const g = guardReport(['2001:4860:4860::8888']);
      const noRoute = decide(obs({ mode: 'guard-doc', ...v6, local: { ok: false, error: 'connect ENETUNREACH', body: null, guard: g } }));
      expect(noRoute.status).toBe('skipped');
      expect(noRoute.detected).toBeNull();
      expect(decide(obs({ mode: 'guard-doc', skip: 'x', local: { ok: false, error: null, body: null, guard: g } })).detected).toBeNull();
    });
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

  it("derives detection from the exit's own failed_at, tags phases, and recovers at the first completed request", () => {
    const iso = (s: number) => new Date((T0 + s) * 1000).toISOString();
    const tl = failureTimeline({
      sample: 2,
      blackholeAt: T0,
      failedAt: T0 + 62.04,
      liftedAt: T0 + 63,
      readyAgainAt: T0 + 80,
      probesBefore: [true, true, true],
      attempts: [
        { t: T0 - 2, done: T0 - 1, outcome: 'tunnelled' },
        { t: T0 + 2, done: T0 + 12, outcome: 'stalled' },
        { t: T0 + 60, done: T0 + 60.1, outcome: 'refused' },
        // Started during the blackhole, answered after it was lifted: the
        // first completion after the lift is the recovery.
        { t: T0 + 62.5, done: T0 + 90, outcome: 'tunnelled' },
        { t: T0 + 85, done: T0 + 95, outcome: 'tunnelled' },
      ],
      flows: [
        // Opened 20 s before the blackhole, logged when the watchdog cut it (t + ms_total = +62.04 s).
        {
          t: iso(-20),
          id: 1,
          seq: 1,
          proto: 'tcp',
          via: 'transparent',
          host: null,
          ip: '1.2.3.4',
          port: 443,
          verdict: 'tunnelled',
          reason: 'tunnel_failed',
          ms_total: 82_040,
        },
        { t: iso(30), id: 2, seq: 2, proto: 'tcp', via: 'transparent', host: null, ip: '1.2.3.4', port: 443, verdict: 'refused', reason: 'connect_timeout' },
      ],
    });
    expect(tl.sample).toBe(2);
    expect(tl.detect_s).toBe(62);
    expect(tl.declared_failed_at).toBe(iso(62.04));
    expect(tl.recovered_at).toBe(iso(90));
    expect(tl.recover_s).toBe(27);
    expect(tl.ready_again_at).toBe(iso(80));
    expect(tl.relays_dropped).toBe(1);
    expect(tl.relay_ids).toEqual([1]);
    expect(tl.first_refusal_at).toBe(iso(60));
    expect(tl.attempts.map((a) => a.phase)).toEqual(['before', 'during', 'during', 'during', 'after']);
    expect(tl.by_phase.during).toEqual({ tunnelled: 1, refused: 1, stalled: 1 });
    expect(tl.attempts[3]).toEqual({ t: iso(62.5), done: iso(90), phase: 'during', outcome: 'tunnelled' });
    // A failed_at from before the blackhole (an earlier failure) is not this one.
    const stale = failureTimeline({
      sample: 1,
      blackholeAt: T0,
      failedAt: T0 - 300,
      liftedAt: null,
      readyAgainAt: null,
      probesBefore: [true, true, true],
      attempts: [
        { t: T0 + 4, done: T0 + 5, outcome: 'refused' },
        { t: T0 + 2, done: T0 + 12, outcome: 'stalled' },
      ],
      flows: [],
    });
    expect(stale.detect_s).toBeNull();
    expect(stale.declared_failed_at).toBeNull();
    expect(stale.attempts.map((a) => a.outcome)).toEqual(['stalled', 'refused']);
  });

  describe('relays cut by the watchdog (review of Tasks 5b to 7, ruling 1)', () => {
    const iso = (s: number) => new Date((T0 + s) * 1000).toISOString();
    const relay = (id: number, openedAt: number, msTotal: number, over: Partial<FlowLine> = {}): FlowLine => ({
      t: iso(openedAt),
      id,
      seq: id,
      proto: 'tcp',
      via: 'transparent',
      host: 'ifconfig.me',
      ip: '34.160.111.145',
      port: 443,
      verdict: 'tunnelled',
      reason: 'tunnel_failed',
      ms_total: msTotal,
      ...over,
    });
    const sample = (n: number, at: number, ready: number | null): TimelineInput => ({
      sample: n,
      blackholeAt: T0 + at,
      failedAt: T0 + at + 60,
      liftedAt: T0 + at + 61,
      readyAgainAt: ready === null ? null : T0 + ready,
      probesBefore: [true, true, true],
      attempts: [],
      flows: [],
    });

    it('counts a line by when it was logged (t + ms_total), not when it opened', () => {
      expect(loggedAt(relay(1, 0, 5_000))).toBe(T0 + 5);
      expect(loggedAt({ ...relay(1, 0, 0), ms_total: null })).toBe(T0);
      // Opened before the blackhole, cut during it: counted.
      expect(relayCuts([sample(1, 10, 100)], [relay(1, 0, 70_000)]).ids).toEqual([[1]]);
      // Opened and logged before the blackhole: not counted.
      expect(relayCuts([sample(1, 10, 100)], [relay(1, 0, 5_000)]).ids).toEqual([[]]);
      // Logged after ready_at: not counted.
      expect(relayCuts([sample(1, 10, 100)], [relay(1, 0, 101_000)]).ids).toEqual([[]]);
    });

    it('counts only tunnelled lines with reason tunnel_failed', () => {
      const lines = [
        relay(1, 20, 50_000, { verdict: 'refused' }),
        relay(2, 20, 50_000, { reason: 'tunnel_stopped' }),
        relay(3, 20, 50_000, { reason: null }),
        relay(4, 20, 50_000),
      ];
      expect(relayCuts([sample(1, 10, 100)], lines).ids).toEqual([[4]]);
    });

    it("gives a line to at most one sample, even when it is listed in two samples' flows (the 2, 2, 1 double count)", () => {
      // The committed run 20261221-123738 listed relay 1753 in samples 1 and 2 and relay 1807 in samples 2 and 3.
      const s1 = { ...sample(1, 0, 90), flows: [relay(10, -8, 70_000), relay(11, 102, 67_000)] };
      const s2 = { ...sample(2, 110, 200), flows: [relay(11, 102, 67_000), relay(12, 212, 60_000)] };
      const s3 = { ...sample(3, 220, 320), flows: [relay(12, 212, 60_000)] };
      const r = relayCuts([s1, s2, s3], []);
      expect(r.ids).toEqual([[10], [11], [12]]);
      expect(r.overlaps).toEqual([]);
      const tl = [s1, s2, s3].map((s, i) => failureTimeline(s, r.ids[i]));
      expect(tl.map((x) => x.relays_dropped)).toEqual([1, 1, 1]);
      expect(tl.reduce((n, x) => n + x.relays_dropped, 0)).toBe(3);
    });

    it('reports overlapping sample windows (and still counts each line once)', () => {
      const r = relayCuts([sample(1, 0, 150), sample(2, 100, 250)], [relay(1, 90, 30_000)]);
      expect(r.overlaps).toHaveLength(1);
      expect(r.overlaps[0]).toMatch(/sample 1.*sample 2/);
      expect(r.ids.flat()).toEqual([1]);
    });

    it("without ready_at, a window ends at the next sample's blackhole", () => {
      expect(relayCuts([sample(1, 0, null), sample(2, 100, 200)], [relay(1, 90, 20_000)]).ids).toEqual([[], [1]]);
    });
  });
});
