// The routing report on canned inputs: Nym's format, the four Result lines,
// a non-Nym outer destination fails Parts 1 and 3, the direct address is
// never written (nor a hash of it), a flow short of 20 successes is marked
// incomplete and fails Part 4, skipped flows print as skipped, Part 3's
// wording, the tunnel-failure subsection and the Limits line.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import type { AgentFile, OuterSummary } from '@airlock/agent';
import type { EscapeOut, FlowLine, OuterFile, TimelineFile } from '@airlock/escape';

import type { LatencyFile, Manifest, SourceIpFile } from '../src/files.js';
import { CAP, FLOWS, median, p95, stats, WANT } from '../src/latency.js';
import type { FlowResult, Sample } from '../src/latency.js';
import { flowResults, parseSampler } from '../src/measure.js';
import { build, markdown } from '../src/render.js';
import type { Inputs } from '../src/render.js';
import { sourceIpRecord } from '../src/sourceip.js';

const RUN = join(__dirname, '..', '..', '..', 'runs', '20261221-111958');
const escape = JSON.parse(readFileSync(join(RUN, 'escape.json'), 'utf8')) as EscapeOut;
const timeline = JSON.parse(readFileSync(join(RUN, 'failure-timeline.json'), 'utf8')) as TimelineFile;
const escapeOuter = JSON.parse(readFileSync(join(RUN, 'outer-destinations.json'), 'utf8')) as OuterFile;

const REAL = '81.2.69.160';
const NYM_EXIT = '185.100.84.186';
const T0 = 1_800_000_000;
const iso = (s: number) => new Date(s * 1000).toISOString();

const outer = (other: string[] = []): OuterSummary => ({
  destinations: [{ address: '85.17.179.216', class: 'nym-gateway', packets: 40, ports: ['tcp/9001'] }, { address: '104.18.0.1', class: 'nym-api', packets: 9, ports: ['tcp/443'] }, ...other.map((a) => ({ address: a, class: 'other' as const, packets: 3, ports: ['tcp/8545'] }))],
  by_class: { 'nym-gateway': 1, 'nym-api': 1, 'nym-client-resolver': 0, other: other.length },
  other,
  result: other.length ? 'FAIL' : 'PASS',
  interface: "exit's outer interface",
});

const samples = (ok: number, fail = 0, ms = 900): Sample[] => [
  ...Array.from({ length: fail }, (_, i) => ({ n: i + 1, t: T0 + i, ms: 30_000, ok: false, timeout: true, error: 'timed out after 30000 ms' })),
  ...Array.from({ length: ok }, (_, i) => ({ n: fail + i + 1, t: T0 + fail + i, ms: ms + i * 10, ok: true, timeout: false, error: null })),
];

function latencyFlows(over: Partial<Record<string, Partial<FlowResult>>> = {}): FlowResult[] {
  const withCt = () => {
    const xs = samples(20, 3);
    xs[0] = { ...xs[0]!, timeout: false, error: 'fetch failed: Connect Timeout Error (attempted addresses: 3.210.29.38:443, timeout: 10000ms)' };
    return xs;
  };
  return FLOWS.map((f) => (f.needsKey ? { id: f.id, what: f.what, chain: f.chain, skipped: 'no key', mixnet: null, direct: null } : { id: f.id, what: f.what, chain: f.chain, skipped: null, mixnet: stats(f.id === 'greenfield-status' ? withCt() : samples(20, 3)), direct: stats(samples(20, 0, 100)), ...over[f.id] }));
}

function latency(flows = latencyFlows(), o = outer()): LatencyFile {
  return {
    format: 'airlock-latency/1',
    run_id: 'r',
    started: iso(T0),
    finished: iso(T0 + 600),
    node: { mixnet: 'v24.22.1', direct: 'v24.22.1' },
    settings: { want: WANT, cap: CAP, timeout_ms: 30_000, pause_ms: 500, fast_fail_pause_ms: 10_000, pacing: '500 ms between attempts', connections: 'warm', direct_path: 'control container' },
    exit_codes: { mixnet: 0, direct: 0 },
    tunnel_setup: null,
    flows,
    outer_destinations: o,
    seq_from: 1,
    seq_to: 10,
    code_commit: 'c',
    code_dirty: false,
  };
}

const agent = (o = outer()): AgentFile => ({ node: 'v24.22.1', summary: { ok: 2, skipped: 3, failed: 0, attempts: 14, failures: 2, timeouts: 1 }, steps: [], outer_destinations: { ...o, classes: {} } }) as unknown as AgentFile;

const manifest: Manifest = {
  format: 'airlock-reproduce/1',
  run_id: 'r',
  started: iso(T0),
  finished: null,
  key: false,
  tunnel_setup: { setup_ms: 8749, first_probe_ms: 5586, total_ms: 14335, generation: 1, at: iso(T0) },
  stages: {
    up: { status: 'done', seq_from: 1, seq_to: 1 },
    escape: { status: 'done', seq_from: 2, seq_to: 3 },
    agent: { status: 'done', seq_from: 4, seq_to: 5 },
    measure: { status: 'done', seq_from: 6, seq_to: 9 },
    report: { status: 'running' },
    evidence: { status: 'pending' },
    down: { status: 'pending' },
  },
};

let seq = 0;
const line = (host: string, port: number, over: Partial<FlowLine> = {}): FlowLine => {
  seq++;
  return { t: iso(T0 + seq), id: seq, seq, proto: port === 53 ? 'dns' : 'tcp', via: port === 53 ? 'dns' : 'transparent', host, ip: '15.197.198.189', port, verdict: 'tunnelled', reason: null, ...over };
};

function inputs(over: Partial<Inputs> = {}): Inputs {
  seq = 0;
  return {
    runId: 'r',
    generatedAt: iso(T0 + 700),
    commit: '0123456789abcdef',
    dirty: false,
    manifest,
    escape,
    timeline,
    escapeOuter,
    agent: agent(),
    latency: latency(),
    sourceip: sourceIpRecord('r', 'https://api.ipify.org', NYM_EXIT, REAL, new Set([NYM_EXIT]), [], iso(T0)),
    flows: [line('api.ipify.org', 443), line('data-seed-prebsc-1-s1.binance.org', 53), line('data-seed-prebsc-1-s1.binance.org', 8545), line('opbnb-testnet-rpc.bnbchain.org', 443, { verdict: 'refused', reason: 'connect_timeout' }), line('opbnb-testnet-rpc.bnbchain.org', 443)],
    ...over,
  };
}

const results = (md: string) => md.split('\n').filter((l) => l.startsWith('Result: '));

describe('the routing report', () => {
  it("follows Nym's format: heading, Node and setup line, four parts each with a Result line, a Limits line", () => {
    const md = markdown(build(inputs()));
    const lines = md.split('\n');
    expect(lines[0]).toBe('# Routing Report: Airlock');
    expect(lines[2]).toBe('Node v24.22.1. Tunnel ready after 14335 ms (build 8749 ms + first probe 5586 ms).');
    expect(lines.filter((l) => /^## [1-4]\. /.test(l)).map((l) => l.slice(0, 6))).toEqual(['## 1. ', '## 2. ', '## 3. ', '## 4. ']);
    expect(results(md)).toHaveLength(4);
    for (const r of results(md)) expect(r).toMatch(/^Result: (PASS|FAIL, )/);
    expect(results(md).every((r) => r.startsWith('Result: PASS'))).toBe(true);
    expect(lines.filter((l) => l.startsWith('Limits: '))).toHaveLength(1);
    expect(md).toContain('## 2. Source IP seen by an echo service (https://api.ipify.org)');
  });

  it('a tunnel that was not the first build says so, with the wall time of airlock up', () => {
    const m: Manifest = { ...manifest, tunnel_setup: { ...manifest.tunnel_setup!, generation: 2 }, stages: { ...manifest.stages, up: { status: 'done', started: iso(T0), finished: iso(T0 + 60.3) } } };
    const md = markdown(build(inputs({ manifest: m })));
    expect(md.split('\n')[2]).toBe('Node v24.22.1. Tunnel ready after 14335 ms (build 8749 ms + first probe 5586 ms, tunnel generation 2: 1 earlier build of this exit did not become ready, and `airlock up` took 60.3 s from start to ready).');
  });

  it('a destination on the outer interface that is not Nym infrastructure fails Part 1 and Part 3, naming it', () => {
    const md = markdown(build(inputs({ agent: agent(outer(['15.197.198.189'])) })));
    const [p1, , p3] = results(md);
    expect(p1).toBe('Result: FAIL, direct connections to 15.197.198.189');
    expect(p3).toBe('Result: FAIL, direct connections to 15.197.198.189');
  });

  it('Part 1 lists every flow-log destination, mixnet or refused, and the clearnet rows from the captures with their reasons', () => {
    const r = build(inputs());
    expect(r.flows.data.rows.map((x) => `${x.proto} ${x.dest} ${x.route}`)).toEqual([
      'dns data-seed-prebsc-1-s1.binance.org mixnet',
      'tcp api.ipify.org:443 mixnet',
      'tcp data-seed-prebsc-1-s1.binance.org:8545 mixnet',
      'tcp opbnb-testnet-rpc.bnbchain.org:443 mixnet',
    ]);
    expect(r.flows.data.rows.find((x) => x.dest.startsWith('opbnb'))).toMatchObject({ tunnelled: 1, refused: 1, reasons: { connect_timeout: 1 } });
    expect(r.flows.data.clearnet.map((c) => c.class)).toEqual(['nym-api', 'nym-gateway', 'nym-client-resolver']);
    for (const c of r.flows.data.clearnet) expect(c.reason).toMatch(/The tunnel itself/);
    expect(r.flows.data.clearnet.find((c) => c.class === 'nym-gateway')?.seen_in).toEqual(['escape', 'agent', 'measure']);
  });

  it('refused UDP (no destination in the log) is not taken for an overflow summary; an overflow summary says how many', () => {
    const base = inputs();
    const r = build({ ...base, flows: [...base.flows, line('x', 0, { proto: 'udp', host: null, ip: null, verdict: 'refused', reason: 'udp_not_carried' }), { ...line('y', 0, { host: null, ip: null, verdict: 'refused', reason: 'destination_not_public' }), count: 70, distinct: 65 } as FlowLine]});
    const dests = r.flows.data.rows.map((x) => x.dest);
    expect(dests).toContain('(UDP datagram: destination not logged)');
    expect(dests).toContain('(overflow summary: 65 distinct destinations)');
    expect(r.flows.data.rows.find((x) => x.dest.startsWith('(overflow'))?.refused).toBe(70);
  });

  it('the latency DNS samples (fresh random names) make one row; baselines made outside the box are listed as clearnet with their reason', () => {
    const base = inputs();
    const r = build({ ...base, flows: [...base.flows, line('airlock-0123456789ab.bnbchain.org', 53, { verdict: 'tunnelled', reason: 'nxdomain' }), line('airlock-ba9876543210.bnbchain.org', 53, { reason: 'nxdomain' })] });
    const rnd = r.flows.data.rows.filter((x) => x.dest.startsWith('airlock-'));
    expect(rnd).toHaveLength(1);
    expect(rnd[0]).toMatchObject({ dest: 'airlock-<random>.bnbchain.org (latency DNS samples)', tunnelled: 2 });
    const md = markdown(r);
    // Clearnet rows come only from the captures; baselines are a sentence, not rows.
    expect(md).not.toMatch(/\| [^|]*baseline[^|]* \| [^|]* \| clearnet \|/);
    expect(md).toMatch(/Outside the box, on purpose and not part of its traffic: the direct latency baseline of Part 4 \(\d+ samples from the control container/);
    expect(md).toContain('the direct half of Part 2 (one request to https://api.ipify.org from this machine; its answer is not written)');
  });

  it("the direct address is never written, nor any hash of it; the mixnet address is the Nym exit's", () => {
    const r = build(inputs());
    const text = markdown(r) + JSON.stringify(r);
    expect(text).not.toContain(REAL);
    for (const alg of ['sha256', 'sha1', 'md5']) expect(text).not.toContain(createHash(alg).update(REAL).digest('hex'));
    expect(text).toContain('203.0.113.7');
    expect(r.source_ip.data).toMatchObject({ mixnet: NYM_EXIT, direct: '203.0.113.7', differ: true, mixnet_is_nym_node: true });
    expect(r.source_ip.result).toMatch(/^PASS, the IPs differ/);
  });

  it('Part 2 fails when the two addresses are the same, and then writes neither', () => {
    const s = sourceIpRecord('r', 'https://api.ipify.org', REAL, REAL, new Set(), [], iso(T0));
    expect(JSON.stringify(s)).not.toContain(REAL);
    const r = build(inputs({ sourceip: s }));
    expect(r.source_ip.result).toBe('FAIL, the mixnet and direct addresses are the same');
  });

  it('a flow with fewer than 20 successes is marked incomplete (not silently accepted) and fails Part 4', () => {
    const short = latencyFlows({ 'eth_getBalance-5611': { mixnet: stats(samples(14, 46)) } });
    const r = build(inputs({ latency: latency(short) }));
    const f = r.latency.data.flows.find((x) => x.id === 'eth_getBalance-5611')!;
    expect(f.mixnet).toMatchObject({ complete: false, successes: 14, attempts: 60, failures: 46, timeouts: 46 });
    expect(f.mixnet?.incomplete).toBe('14 of 20 successes in 60 attempts (cap of 60 attempts reached)');
    expect(r.latency.result).toBe('FAIL, incomplete: eth_getBalance-5611 mixnet (14 of 20 successes in 60 attempts (cap of 60 attempts reached))');
    expect(markdown(r)).toMatch(/14\/60 \(46 failed, 46 timed out\), incomplete/);
  });

  it('skipped flows are printed as skipped, on both paths, and do not fail Part 4', () => {
    const md = markdown(build(inputs()));
    const row = md.split('\n').find((l) => l.includes('signed transaction broadcast'))!;
    expect(row.match(/skipped: no key/g)).toHaveLength(2);
    expect(results(md)[3]).toMatch(/^Result: PASS, .*skipped: signed-tx-97 \(no key\)/);
  });

  it('Part 4 publishes attempts, failures and timeouts beside the median and p95', () => {
    const md = markdown(build(inputs()));
    expect(md).toMatch(/\| JSON-RPC eth_blockNumber, BSC testnet .* \| \d+ \| \d+ \| 20\/23 \(3 failed, 3 timed out\) \| \d+ \| \d+ \| 20\/20 \(0 failed, 0 timed out\) \|/);
  });

  it("Part 3: 0 of N attempted, both guard variants, the sentence that the documented check stops less, not-attempted rows with reasons", () => {
    const md = markdown(build(inputs()));
    expect(md).toContain('| box | 0 of 13 attempted |');
    expect(md).toContain('| guard-strict | 6 of 15 attempted |');
    expect(md).toContain('| guard-doc | 14 of 14 attempted |');
    expect(md).toContain("Nym's documented check stops less: it detects and does not stop (it detected 7 of its 14 escapes)");
    expect(md).toMatch(/- box `fetch-ip`: /);
    expect(md).toMatch(/- box `ipv6-connect`: no IPv6 address in the box/);
    expect(results(md)[2]).toBe("Result: PASS, box 0 of 13 attempted; nothing left exit's outer interface except Nym infrastructure");
  });

  it('Tunnel failure: every sample, min/median/max of detection and recovery, the count, and the detection window', () => {
    const md = markdown(build(inputs()));
    expect(md).toContain('### Tunnel failure');
    for (const s of timeline.samples) expect(md).toContain(`| ${s.sample} | ${s.blackhole_at} |`);
    expect(md).toContain('Detection: min 48.9 s, median 59.2 s, max 62.3 s (3 samples)');
    expect(md).toContain('Recovery after the blackhole was lifted: min 31.3 s, median 48.8 s, max 266.6 s (3 samples)');
    expect(md).toMatch(/Detection window: .* at most about 75 s; measured 48\.9 s to 62\.3 s/);
  });

  it('Limits names the patched SDK with its diff and upstream links, the measured connect failures, macOS only, the detection window, UDP, IPv6, on-chain privacy, sample sizes', () => {
    const r = build(inputs());
    const l = r.limits.join('; ');
    expect(l).toContain('vendor/nym-sdk.airlock.diff');
    expect(l).toContain('nymtech/nym#7400');
    expect(l).toContain('nymtech/nym#7416');
    expect(l).toContain('stop-gap');
    // Over the agent and measure stages only (seq 4-9 here): the refused opBNB line is seq 4, the escape-stage lines are excluded.
    expect(l).toContain('a fresh-connect failure rate for the whole path was not measured in this run');
    expect(l).toContain("exit's own dial through the tunnel (15 s limit) timed out on 1 of 2 box TCP connections in the agent and measure stages (50%; the escape suite's blackholes excluded");
    expect(l).toContain("1 latency attempt(s) and 0 agent tr(ies) ended in the client's own connect timeout");
    expect(l).toContain('[nymtech/nym#7400](https://github.com/nymtech/nym/issues/7400)');
    expect(l).toContain("2 of the agent's 14 tries failed (1 timed out), every try recorded in agent.json");
    expect(l).toContain('15 of 115 latency attempts through the mixnet failed (14 timed out), counted in Part 4');
    expect(l).toMatch(/Docker Desktop on macOS only so far; a Linux host is unverified/);
    expect(l).toMatch(/detection window: .*measured 48\.9 s to 62\.3 s/);
    expect(l).toMatch(/UDP other than DNS is refused/);
    expect(l).toMatch(/IPv6 is off in the box/);
    expect(l).toMatch(/on-chain address privacy is out of scope/);
    expect(l).toMatch(/one machine, one run; samples: 20 successes per flow and path \(at most 60 attempts\), 3 tunnel-failure samples/);
  });

  it('a missing file is reported as not measured, never as a pass', () => {
    const r = build(inputs({ latency: null, sourceip: null }));
    expect(r.latency.result).toBe('FAIL, not measured (latency.json missing)');
    expect(r.source_ip.result).toBe('FAIL, not measured (sourceip.json missing)');
    expect(r.flows.result).toMatch(/^FAIL, exit's outer interface not captured for: measure/);
  });
});

describe('latency maths and the sampler output', () => {
  it('median and p95 (nearest rank)', () => {
    expect(median([5, 1, 3])).toBe(3);
    expect(median([4, 1, 3, 2])).toBe(3);
    expect(p95(Array.from({ length: 20 }, (_, i) => i + 1))).toBe(19);
    expect(p95([7])).toBe(7);
  });
  it('stats counts failures and timeouts and medians only the successes', () => {
    const s = stats(samples(20, 2, 1000));
    expect(s).toMatchObject({ attempts: 22, successes: 20, failures: 2, timeouts: 2, complete: true, incomplete: null, median_ms: 1095 });
  });
  it('parses the sampler lines; a flow skipped on one path is skipped', () => {
    const box = parseSampler(['META {"node":"v24.22.1"}', 'SAMPLE {"flow":"dns-lookup","n":1,"t":1,"ms":800,"ok":true,"timeout":false,"error":null}', 'SKIP {"flow":"signed-tx-97","reason":"no key"}', 'noise']);
    const direct = parseSampler(['SAMPLE {"flow":"dns-lookup","n":1,"t":1,"ms":3,"ok":true,"timeout":false,"error":null}']);
    const r = flowResults(box, direct, 1, 60);
    expect(r.find((f) => f.id === 'signed-tx-97')).toMatchObject({ skipped: 'no key', mixnet: null, direct: null });
    expect(r.find((f) => f.id === 'dns-lookup')?.mixnet).toMatchObject({ successes: 1, complete: true, median_ms: 800 });
    expect(r.find((f) => f.id === 'eth_blockNumber-97')?.mixnet).toMatchObject({ successes: 0, complete: false });
    expect(box.node).toBe('v24.22.1');
  });
});
