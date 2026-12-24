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

import type { LatencyFile, Manifest } from '../src/files.js';
import { CAP, FLOWS, median, p95, stats, WANT } from '../src/latency.js';
import type { FlowResult, Sample } from '../src/latency.js';
import { flowResults, parseSampler } from '../src/measure.js';
import { build, markdown, upstreamFix } from '../src/render.js';
import type { Inputs } from '../src/render.js';
import { sourceIpRecord } from '../src/sourceip.js';

const RUN = join(__dirname, '..', '..', '..', 'runs', '20261221-111958');
const escapeFile = JSON.parse(readFileSync(join(RUN, 'escape.json'), 'utf8')) as EscapeOut;
const okCap = (packets: number) => ({ read_exit: 0, packets, ok: true, error: null, recorded: true, basis: 'every packet read back' });
// The fixture's captures as a run made under the capture check records them (tests here set the capture
// status themselves; the committed run predates the check and records none).
const escape: EscapeOut = {
  ...escapeFile,
  captures: { control: okCap(500), 'guard-doc': okCap(500), 'guard-strict': okCap(200), 'box-outer': okCap(90_000), 'box-inner': okCap(700) },
};
const timeline = JSON.parse(readFileSync(join(RUN, 'failure-timeline.json'), 'utf8')) as TimelineFile;
const escapeOuter = JSON.parse(readFileSync(join(RUN, 'outer-destinations.json'), 'utf8')) as OuterFile;

const REAL = '81.2.69.160';
const NYM_EXIT = '185.100.84.186';
const T0 = 1_800_000_000;
const iso = (s: number) => new Date(s * 1000).toISOString();

const outer = (other: string[] = []): OuterSummary => ({
  destinations: [
    { address: '85.17.179.216', class: 'nym-gateway', packets: 40, ports: ['tcp/9001'] },
    { address: '104.18.0.1', class: 'nym-api', packets: 9, ports: ['tcp/443'] },
    ...other.map((a) => ({ address: a, class: 'other' as const, packets: 3, ports: ['tcp/8545'] })),
  ],
  by_class: { 'nym-gateway': 1, 'nym-api': 1, 'nym-client-resolver': 0, other: other.length },
  other,
  result: other.length ? 'FAIL' : 'PASS',
  interface: "exit's outer interface",
  capture: { read_exit: 0, packets: 49 + other.length * 3, ok: true, error: null },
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
  return FLOWS.map((f) =>
    f.needsKey
      ? { id: f.id, what: f.what, chain: f.chain, skipped: 'no key', mixnet: null, direct: null }
      : {
          id: f.id,
          what: f.what,
          chain: f.chain,
          skipped: null,
          mixnet: stats(f.id === 'greenfield-status' ? withCt() : samples(20, 3)),
          direct: stats(samples(20, 0, 100)),
          ...over[f.id],
        },
  );
}

function latency(flows = latencyFlows(), o = outer()): LatencyFile {
  return {
    format: 'airlock-latency/1',
    run_id: 'r',
    started: iso(T0),
    finished: iso(T0 + 600),
    node: { mixnet: 'v24.22.1', direct: 'v24.22.1' },
    settings: {
      want: WANT,
      cap: CAP,
      timeout_ms: 30_000,
      pause_ms: 500,
      fast_fail_pause_ms: 10_000,
      pacing: '500 ms between attempts',
      connections: 'warm',
      direct_path: 'control container',
    },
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

const agent = (o = outer()): AgentFile =>
  ({
    node: 'v24.22.1',
    summary: { ok: 2, skipped: 3, failed: 0, attempts: 14, failures: 2, timeouts: 1 },
    steps: [],
    outer_destinations: { ...o, classes: {} },
  }) as unknown as AgentFile;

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
  return {
    t: iso(T0 + seq),
    id: seq,
    seq,
    proto: port === 53 ? 'dns' : 'tcp',
    via: port === 53 ? 'dns' : 'transparent',
    host,
    ip: '15.197.198.189',
    port,
    verdict: 'tunnelled',
    reason: null,
    ...over,
  };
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
    flows: [
      line('api.ipify.org', 443),
      line('data-seed-prebsc-1-s1.binance.org', 53),
      line('data-seed-prebsc-1-s1.binance.org', 8545),
      line('opbnb-testnet-rpc.bnbchain.org', 443, { verdict: 'refused', reason: 'connect_timeout' }),
      line('opbnb-testnet-rpc.bnbchain.org', 443),
    ],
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
    const m: Manifest = {
      ...manifest,
      tunnel_setup: { ...manifest.tunnel_setup!, generation: 2 },
      stages: { ...manifest.stages, up: { status: 'done', started: iso(T0), finished: iso(T0 + 60.3) } },
    };
    const md = markdown(build(inputs({ manifest: m })));
    expect(md.split('\n')[2]).toBe(
      'Node v24.22.1. Tunnel ready after 14335 ms (build 8749 ms + first probe 5586 ms; `airlock up` took 60.3 s from start to ready; the tunnel was generation 2: exit bumps the generation on every lifecycle change (build, start, stop, failure) and does not record which, so that an earlier build did not become ready is an inference, not a record).',
    );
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
    const r = build({
      ...base,
      flows: [
        ...base.flows,
        line('x', 0, { proto: 'udp', host: null, ip: null, verdict: 'refused', reason: 'udp_not_carried' }),
        { ...line('y', 0, { host: null, ip: null, verdict: 'refused', reason: 'destination_not_public' }), count: 70, distinct: 65 } as FlowLine,
      ],
    });
    const dests = r.flows.data.rows.map((x) => x.dest);
    expect(dests).toContain('(UDP datagram: destination not logged)');
    expect(dests).toContain('(overflow summary: 65 distinct destinations)');
    expect(r.flows.data.rows.find((x) => x.dest.startsWith('(overflow'))?.refused).toBe(70);
  });

  it('the latency DNS samples (fresh random names) make one row; baselines made outside the box are listed as clearnet with their reason', () => {
    const base = inputs();
    const r = build({
      ...base,
      flows: [
        ...base.flows,
        line('airlock-0123456789ab.bnbchain.org', 53, { verdict: 'tunnelled', reason: 'nxdomain' }),
        line('airlock-ba9876543210.bnbchain.org', 53, { reason: 'nxdomain' }),
      ],
    });
    const rnd = r.flows.data.rows.filter((x) => x.dest.startsWith('airlock-'));
    expect(rnd).toHaveLength(1);
    expect(rnd[0]).toMatchObject({ dest: 'airlock-<random>.bnbchain.org (latency DNS samples)', tunnelled: 2 });
    const md = markdown(r);
    // Clearnet rows come only from the captures; baselines are a sentence, not rows.
    expect(md).not.toMatch(/\| [^|]*baseline[^|]* \| [^|]* \| clearnet \|/);
    expect(md).toMatch(
      /Outside the box, on purpose and not part of its traffic: the direct latency baseline of Part 4 \(\d+ samples from the control container/,
    );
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
    expect(md).toMatch(
      /\| JSON-RPC eth_blockNumber, BSC testnet .* \| \d+ \| \d+ \| 20\/23 \(3 failed, 3 timed out\) \| \d+ \| \d+ \| 20\/20 \(0 failed, 0 timed out\) \|/,
    );
  });

  it("Part 4 counts a client's own connect timeout as timed out (the sampler marked it a plain failure)", () => {
    const md = markdown(build(inputs()));
    // Greenfield: 3 failed, 2 by the sampler's 30 s limit, 1 by the client's connect timeout.
    expect(md).toMatch(/\| Greenfield testnet read[^|]* \| \d+ \| \d+ \| 20\/23 \(3 failed, 3 timed out\) \|/);
    expect(md).toMatch(/Timed out: the sampler's 30000 ms limit or the client's own connect timeout/);
  });

  it('Part 3: 0 of N attempted, both guard variants, the sentence that the documented check stops less, not-attempted rows with reasons', () => {
    const md = markdown(build(inputs()));
    expect(md).toContain('| box | 0 of 13 attempted |');
    expect(md).toContain('| guard-strict | 6 of 15 attempted |');
    expect(md).toContain('| guard-doc | 14 of 14 attempted |');
    expect(md).toContain("Nym's documented check stops less: it detects and does not stop (it detected 7 of its 14 escapes)");
    expect(md).toMatch(/- box `fetch-ip`: /);
    expect(md).toMatch(/- box `ipv6-connect`: no IPv6 address in the box/);
    expect(results(md)[2]).toBe(
      "Result: PASS, box 0 of 13 attempted (floor: at least 10, with a control that escaped: 14 of 14); nothing left exit's outer interface except Nym infrastructure",
    );
    expect(md).toContain('The same 15 attempts ran in 4 columns: an ordinary container (`control`)');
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
    expect(l).toContain(
      "exit's own dial through the tunnel (15 s limit) timed out on 1 of 2 box TCP connections in the agent and measure stages (50%; the escape suite's blackholes excluded",
    );
    expect(l).toContain("1 latency attempt(s) and 0 agent tr(ies) ended in the client's own connect timeout");
    expect(l).toContain('[nymtech/nym#7400](https://github.com/nymtech/nym/issues/7400)');
    expect(l).toContain("2 of the agent's 14 tries failed (1 timed out), every try recorded in agent.json");
    expect(l).toContain(
      "15 of 115 latency attempts through the mixnet failed (15 timed out, 1 of them by the client's own connect timeout), counted in Part 4",
    );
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

describe('no vacuous PASS (review of Tasks 5b to 7, ruling 2)', () => {
  const summary = (box: Partial<EscapeOut['summary']['box']>, control: EscapeOut['summary']['control'] | null = escape.summary.control!) => {
    const s: EscapeOut['summary'] = { ...escape.summary, box: { ...escape.summary.box!, ...box } };
    if (control === null) delete s.control;
    else s.control = control;
    return s;
  };

  it('Part 3: box 0 of 0 attempted is FAIL', () => {
    const r = build(inputs({ escape: { ...escape, summary: summary({ attempted: 0, skipped: 14, tunnelled: 0, blocked: 0 }) } }));
    expect(r.bypass.result).toBe('FAIL, box 0 of 0 attempted: below the floor of at least 10 box attempts with positive evidence that they were made');
  });

  it('Part 3: fewer box attempts than the floor is FAIL', () => {
    expect(build(inputs({ escape: { ...escape, summary: summary({ attempted: 9 }) } })).bypass.result).toMatch(
      /^FAIL, box 0 of 9 attempted: below the floor of at least 10/,
    );
  });

  it('Part 3: a run without the control column is FAIL, and the text names only the columns that ran', () => {
    const e = { ...escape, summary: { box: escape.summary.box! }, modes: escape.modes.filter((m) => m.mode === 'box') };
    const r = build(inputs({ escape: e }));
    expect(r.bypass.result).toBe('FAIL, no control column: without a control that escapes, the capture is not shown to see an escape');
    const md = markdown(r);
    expect(md).toContain('The same 15 attempts ran in 1 column: the box.');
    expect(md).not.toContain('four columns');
  });

  it('Part 3: a control that never escaped is FAIL', () => {
    const r = build(inputs({ escape: { ...escape, summary: summary({}, { ...escape.summary.control!, escaped: 0, failed: 14 }) } }));
    expect(r.bypass.result).toMatch(/^FAIL, the control escaped 0 of/);
  });

  it('an empty or unreadable escape capture fails Parts 1 and 3', () => {
    const e = {
      ...escape,
      captures: {
        ...escape.captures,
        'box-outer': { read_exit: 0, packets: 0, ok: false, error: 'no packet in the capture', recorded: true, basis: 'every packet read back' },
      },
    };
    const r = build(inputs({ escape: e }));
    expect(r.flows.result).toMatch(/^FAIL, exit's outer capture is missing, empty or unreadable: escape \(no packet in the capture/);
    expect(r.bypass.result).toMatch(/^FAIL, a capture is missing, empty or unreadable: box-outer \(no packet in the capture/);
  });

  it('an agent or measure capture tcpdump could not read fails Part 1', () => {
    const o = { ...outer(), capture: { read_exit: 1, packets: 10, ok: false, error: 'tcpdump -r exit 1: truncated dump file' } };
    expect(build(inputs({ agent: agent(o) })).flows.result).toMatch(/^FAIL, exit's outer capture is missing, empty or unreadable: agent \(tcpdump -r exit 1/);
    const { capture: _none, ...noCapture } = outer();
    const empty = { ...noCapture, destinations: [] };
    expect(build(inputs({ latency: latency(undefined, empty) })).flows.result).toMatch(/measure \(no packet, and tcpdump's exit status was not recorded/);
  });

  it('a capture whose exit status was not recorded (older files) is judged by its packets, and Limits says so', () => {
    const { capture: _c, ...old } = outer();
    const r = build(inputs({ agent: agent(old as OuterSummary), latency: latency(undefined, old as OuterSummary) }));
    expect(r.flows.pass).toBe(true);
    expect(r.limits.join('; ')).toContain(
      "tcpdump -r's exit status was not recorded for the outer capture of agent and measure (judged by packet count: 49 and 49)",
    );
  });

  it('an escape.json decided before the capture check fails Part 3 until it is re-decided', () => {
    const { captures: _x, ...old } = escape;
    expect(build(inputs({ escape: old as EscapeOut })).bypass.result).toBe(
      'FAIL, escape.json records no capture check (decided before it existed): re-decide it with airlock escape --redecide',
    );
  });

  it('Part 2 is PASS only if the addresses differ and the mixnet address is in the Nym API node directory', () => {
    const notNym = sourceIpRecord('r', 'https://api.ipify.org', '198.51.100.9', REAL, new Set([NYM_EXIT]), [], iso(T0));
    expect(build(inputs({ sourceip: notNym })).source_ip.result).toBe(
      "FAIL, the IPs differ but the mixnet address is not in the Nym API's node directory (as fetched): the path may exit through something that is not a Nym node",
    );
    expect(build(inputs()).source_ip.result).toBe("PASS, the IPs differ and the mixnet address is a Nym node's (in the Nym API's node directory)");
  });
});

describe('relays, attribution, identification and disclosure (review of Tasks 5b to 7)', () => {
  it('relays cut: each sample with its flow ids, and the rule that counts them', () => {
    const t = { ...timeline, samples: timeline.samples.map((s, k) => ({ ...s, relays_dropped: 1, relay_ids: [1698 + k] })) };
    const md = markdown(build(inputs({ timeline: t })));
    expect(md).toContain('| Sample | Blackhole | Declared failed | Detect s | Relays cut | Lifted | Recovered | Recover s |');
    expect(md).toContain('Open relays cut by the watchdog: 1, 1, 1 (flow ids 1698; 1699; 1700)');
    expect(md).toMatch(
      /a `tunnelled` line with reason `tunnel_failed`, logged \(t \+ ms_total\) between the blackhole and ready_at, each line in one sample at most/,
    );
  });

  it('no relay cut in any sample: said plainly', () => {
    const t = { ...timeline, samples: timeline.samples.map((s) => ({ ...s, relays_dropped: 0, relay_ids: [] })) };
    expect(markdown(build(inputs({ timeline: t })))).toContain(
      'Open relays cut by the watchdog: none in any sample; cutting an open relay is not shown by this run.',
    );
  });

  it('"Seen in" follows agent.json: a line the agent matched is the agent\'s, whatever the stage seq range says', () => {
    const base = inputs();
    // seq 6 is in the measure range (6-9) of the manifest, but agent.json matched it.
    const a = { ...agent(), steps: [{ step: 'subscribe', flow_ids: [6], refused: [], other_flow_ids: [], calls: [] }] } as unknown as AgentFile;
    const flows = [...base.flows, line('opbnb-testnet.publicnode.com', 443)];
    const r = build({ ...base, agent: a, flows });
    expect(r.flows.data.rows.find((x) => x.dest === 'opbnb-testnet.publicnode.com:443')?.stages).toEqual(['agent']);
  });

  it('Limits lists an outer destination identified only by a shared-hosting address (or a Nym API name not recorded)', () => {
    const r = build(inputs());
    const l = r.limits.join('; ');
    expect(l).toContain(
      'identified only by address: 104.18.0.1 (nym-api, tcp/443; which Nym API host name it was resolved from was not recorded in this run, and the list includes shared CDN names (Vercel, Fastly, media-platform.net), so a direct connection to another site on the same address would be classed the same way)',
    );
  });

  it("a re-matched agent.json is disclosed, with what the day's match gives under the current rule", () => {
    const a = {
      ...agent(),
      result: 'PASS',
      reassembled: true,
      redecided_at: '2026-12-21T13:30:00.000Z',
      first_decision: {
        result: 'FAIL',
        reasons: ['step subscribe says ok but no tunnelled TCP line matches it'],
        recorded_result: 'PASS',
        decided_at: '2026-12-21T13:02:22.000Z',
        code_commit: '1adfa849f2156b5e',
        flow_ids: {},
      },
    } as unknown as AgentFile;
    const l = build(inputs({ agent: a })).limits.join('; ');
    expect(l).toContain(
      "agent.json was re-matched from this run's flows.jsonl after the run (2026-12-21T13:30:00.000Z, airlock agent --redecide): a relay is logged when it ends, and a connection still open when the box exited was logged after the agent stage had read the log; the match made on the day said PASS, and under the current rule (an ok step needs a tunnelled TCP line) it would have given FAIL: step subscribe says ok but no tunnelled TCP line matches it",
    );
  });

  it("the agent's later re-runs are named as outside every PASS", () => {
    const a = { ...agent(), reruns: [{ steps: ['evidence'], started: iso(T0), finished: iso(T0 + 1), result: 'PASS', reasons: [] }] } as unknown as AgentFile;
    expect(build(inputs({ agent: a })).limits.join('; ')).toContain(
      'agent.json keeps 1 later re-run (evidence) under reruns, with its own flows and outer capture; that traffic is outside every Result in this report',
    );
  });

  it('a re-run that started after the report stage (evidence, which anchors this report) changes nothing in it: neither its tries nor a re-runs clause', () => {
    const at = iso(T0 + 600);
    const m: Manifest = { ...manifest, stages: { ...manifest.stages, report: { status: 'done', started: at } } };
    const call = (ok: boolean) => ({ name: 'x', chain: 97, ok, attempts: [{ n: 1, t: T0, done: T0 + 1, ok, timeout: false, error: ok ? null : 'e' }] });
    const main = { step: 'mcp-reads', status: 'ok', calls: [call(true), call(false)] };
    const waiting = { step: 'evidence', status: 'skipped', reason: 'no routing report yet', calls: [] };
    const ev = { step: 'evidence', status: 'failed', calls: [call(false), call(false), call(false)] };
    const before = {
      ...agent(),
      summary: { ok: 1, skipped: 1, failed: 0, attempts: 2, failures: 1, timeouts: 0 },
      steps: [main, waiting],
    } as unknown as AgentFile;
    const after = {
      ...before,
      summary: { ok: 1, skipped: 0, failed: 1, attempts: 5, failures: 4, timeouts: 0 },
      steps: [main, ev],
      reruns: [{ steps: ['evidence'], started: iso(T0 + 601), finished: iso(T0 + 700), result: 'PASS', reasons: [], replaced: [waiting] }],
    } as unknown as AgentFile;
    const a = markdown(build(inputs({ manifest: m, agent: before })));
    const b = markdown(build(inputs({ manifest: m, agent: after })));
    expect(b).toBe(a);
    expect(a).toContain("1 of the agent's 2 tries failed");
    expect(a).toContain('1 ok, 1 skipped, 0 failed');
  });

  it("no Result covers whether the agent's steps succeeded: Limits says so with their counts at the time of the report", () => {
    const a = { ...agent(), key: true, summary: { ok: 0, skipped: 1, failed: 4, attempts: 34, failures: 24, timeouts: 12 } } as unknown as AgentFile;
    const l = build(inputs({ agent: a })).limits.join('; ');
    expect(l).toContain(
      "the agent's steps are not judged by any Result in this report (Part 1 covers where their traffic went, not whether a step succeeded): when this report was made, 0 ok, 1 skipped, 4 failed (agent.json)",
    );
  });

  it('with a key, Limits says evidence comes after the report, requires only the chain-97 anchor, and the Greenfield upload is not done', () => {
    const a = { ...agent(), key: true } as unknown as AgentFile;
    const l = build(inputs({ agent: a })).limits.join('; ');
    expect(l).toContain('the evidence step runs after this report and anchors its SHA-256 on BSC testnet (97)');
    expect(l).toContain('the Greenfield upload is not done: the unmodified @bnb-chain/mcp 1.6.0');
    expect(build(inputs()).limits.join('; ')).not.toContain('the evidence step runs after this report');
  });

  it("Part 4 says what it covers: time only; its signed-transaction flow is a broadcast it times, not the agent's transactions", () => {
    const md = markdown(build(inputs()));
    const part4 = md.slice(md.indexOf('## 4.'));
    expect(part4).toContain(
      "Part 4 measures time only: a flow passes with 20 successful samples on both paths. The signed-transaction flow times the broadcast (eth_sendRawTransaction) of a 0-value self-transfer and does not wait for it to be mined; it is not the agent's own transactions, whose outcomes are in agent.json and are not judged by any Result here.",
    );
  });

  it('a resumed run says which tunnel the setup time belongs to', () => {
    const m: Manifest = { ...manifest, resumes: [{ from: 'agent', at: iso(T0 + 100), previous_tunnel_setup: { ...manifest.tunnel_setup!, total_ms: 20000 } }] };
    const md = markdown(build(inputs({ manifest: m })));
    expect(md.split('\n')[2]).toContain('the run was resumed from agent: stages before it ran on an earlier tunnel (ready after 20000 ms)');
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
    const box = parseSampler([
      'META {"node":"v24.22.1"}',
      'SAMPLE {"flow":"dns-lookup","n":1,"t":1,"ms":800,"ok":true,"timeout":false,"error":null}',
      'SKIP {"flow":"signed-tx-97","reason":"no key"}',
      'noise',
    ]);
    const direct = parseSampler(['SAMPLE {"flow":"dns-lookup","n":1,"t":1,"ms":3,"ok":true,"timeout":false,"error":null}']);
    const r = flowResults(box, direct, 1, 60);
    expect(r.find((f) => f.id === 'signed-tx-97')).toMatchObject({ skipped: 'no key', mixnet: null, direct: null });
    expect(r.find((f) => f.id === 'dns-lookup')?.mixnet).toMatchObject({ successes: 1, complete: true, median_ms: 800 });
    expect(r.find((f) => f.id === 'eth_blockNumber-97')?.mixnet).toMatchObject({ successes: 0, complete: false });
    expect(box.node).toBe('v24.22.1');
  });
});

describe('what a report says about the upstream fix', () => {
  it('keeps the wording of the day for runs before the merge', () => {
    expect(upstreamFix('20261221-151340')).toMatch(/^fix in review in /);
    expect(upstreamFix('20261222-235959')).toMatch(/^fix in review in /);
  });
  it('says merged, not released, from the day of the merge', () => {
    for (const id of ['20261223-000000', '20270105-101010']) {
      expect(upstreamFix(id)).toContain('merged into develop on 2026-12-23');
      expect(upstreamFix(id)).toContain('not in a crate release yet');
    }
  });
});
