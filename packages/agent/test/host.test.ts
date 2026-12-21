// The host side of `airlock agent`: flow lines matched to steps by
// destination and time, the outer check, the key passed by name only and
// never written, this machine's address never written.

import { describe, expect, it } from 'vitest';

import type { FlowLine } from '@airlock/escape';

import { agentLine, assembleAgent, parseAgentOutput, redecideAgent, scrubber } from '../src/agent.js';
import { settledFlows } from '../src/stage.js';
import { attribute } from '../src/match.js';
import { boxArgs } from '../src/stage.js';
import type { OuterSummary } from '../src/stage.js';
import { sanitize } from '@airlock/escape';
import type { StepRecord } from '../src/steps.js';
import { ORDER as HOST_ORDER, redactor as hostRedactor } from '../src/steps.js';
import { ORDER as BOX_ORDER } from '../box/run.ts';
import { redactor as boxRedactor } from '../box/key.ts';

const T0 = 1_800_000_000;
const KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const iso = (s: number) => new Date(s * 1000).toISOString();
let seq = 0;
function line(t: number, host: string | null, port: number, over: Partial<FlowLine> = {}): FlowLine {
  seq++;
  return {
    t: iso(T0 + t),
    id: 100 + seq,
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
}
function step(name: StepRecord['step'], t: number, done: number, dests: string[], status: StepRecord['status'] = 'ok'): StepRecord {
  return {
    step: name,
    status,
    reason: null,
    tx: null,
    chain: null,
    ms: (done - t) * 1000,
    t: T0 + t,
    done: T0 + done,
    attempts: 1,
    failures: 0,
    timeouts: 0,
    destinations: dests,
    calls: [],
    detail: {},
  };
}
const outer = (other: string[] = []): OuterSummary => ({
  destinations: [
    { address: '85.17.179.216', class: 'nym-gateway', packets: 10, ports: ['tcp/9001'] },
    ...other.map((a) => ({ address: a, class: 'other' as const, packets: 1, ports: ['tcp/443'] })),
  ],
  by_class: { 'nym-gateway': 1, 'nym-api': 0, 'nym-client-resolver': 0, other: other.length },
  other,
  result: other.length ? 'FAIL' : 'PASS',
  interface: 'x',
});

describe('flow lines to steps', () => {
  const steps = [
    step('mcp-reads', 0, 100, ['data-seed-prebsc-1-s1.binance.org:8545', 'opbnb-testnet-rpc.bnbchain.org:443']),
    step('subscribe', 101, 161, ['opbnb-testnet.publicnode.com:443']),
  ];

  it('by destination and time; DNS lookups of a step host count; refusals listed with their reason', () => {
    const ls = [
      line(1, 'data-seed-prebsc-1-s1.binance.org', 53),
      line(2, 'data-seed-prebsc-1-s1.binance.org', 8545),
      line(50, 'opbnb-testnet-rpc.bnbchain.org', 443, { verdict: 'refused', reason: 'connect_timeout' }),
      line(102, 'opbnb-testnet.publicnode.com', 443),
    ];
    const { byStep, unattributed } = attribute(ls, steps);
    expect(byStep['mcp-reads']?.flow_ids).toEqual([ls[0]!.id, ls[1]!.id]);
    expect(byStep['mcp-reads']?.refused).toEqual([{ id: ls[2]!.id, reason: 'connect_timeout', dest: 'opbnb-testnet-rpc.bnbchain.org:443' }]);
    expect(byStep['subscribe']?.flow_ids).toEqual([ls[3]!.id]);
    expect(unattributed).toEqual([]);
  });

  it('a line just inside the slack goes to the step whose destination it is, not the neighbour', () => {
    const l = line(100.5, 'opbnb-testnet.publicnode.com', 443);
    expect(attribute([l], steps).byStep['subscribe']?.flow_ids).toEqual([l.id]);
  });

  it('an unexpected destination in a step window is kept as other_flow_ids; a line in no window is unattributed', () => {
    const odd = line(10, 'dappbay.bnbchain.org', 443);
    const late = line(400, 'example.org', 443);
    const r = attribute([odd, late], steps);
    expect(r.byStep['mcp-reads']?.other_flow_ids).toEqual([odd.id]);
    expect(r.unattributed).toEqual([late.id]);
  });
});

describe('agent.json', () => {
  const meta = { id: 'r1', commit: 'c', dirty: false, started: iso(T0), finished: iso(T0 + 200), key: false };
  const printed = (steps: StepRecord[]) =>
    parseAgentOutput([...steps.map((s) => `STEP ${JSON.stringify(s)}`), 'AGENT {"node":"v24.22.1","chains":[97,5611,"greenfield_5600-1"]}']);
  const run = (flows: FlowLine[], o = outer()) => ({ flows, outer: o, since: 0, code: 0, errTail: '', exitImage: null, boxImage: null });

  it('PASS when exit carried every line and its outer interface saw only Nym', () => {
    const s = [step('identity', 0, 0, [], 'skipped'), step('mcp-reads', 0, 10, ['data-seed-prebsc-1-s1.binance.org:8545'])];
    const a = assembleAgent(run([line(1, 'data-seed-prebsc-1-s1.binance.org', 8545)]), printed(s), meta, ['identity', 'mcp-reads']);
    expect(a.result).toBe('PASS');
    expect(a.steps[1]?.flow_ids).toHaveLength(1);
    expect(a.node).toBe('v24.22.1');
    expect(a.summary).toMatchObject({ ok: 1, skipped: 1, failed: 0 });
  });

  it('result is the routing verdict, not step success: the note says so, and the printed line puts the step counts beside it', () => {
    const s = [step('mcp-reads', 0, 10, ['data-seed-prebsc-1-s1.binance.org:8545'], 'failed')];
    const a = assembleAgent(run([line(1, 'data-seed-prebsc-1-s1.binance.org', 8545)]), printed(s), meta, ['mcp-reads']);
    expect(a.result).toBe('PASS');
    expect(a.note).toMatch(/^`result` is the routing verdict of the agent stage/);
    expect(a.note).toMatch(/does not say whether the steps succeeded/);
    expect(agentLine(a)).toBe("routing PASS (where the agent's traffic went, not whether its steps succeeded); steps: 0 ok, 0 skipped, 1 failed");
  });

  it('FAIL when the outer interface carried anything that is not Nym infrastructure', () => {
    const s = [step('mcp-reads', 0, 10, ['data-seed-prebsc-1-s1.binance.org:8545'])];
    const a = assembleAgent(run([line(1, 'data-seed-prebsc-1-s1.binance.org', 8545)], outer(['15.197.198.189'])), printed(s), meta, ['mcp-reads']);
    expect(a.result).toBe('FAIL');
    expect(a.reasons.join(' ')).toMatch(/not Nym infrastructure/);
  });

  it('FAIL when a step that ran has no flow line, or a wanted step printed nothing', () => {
    const a = assembleAgent(run([]), printed([step('subscribe', 0, 60, ['opbnb-testnet.publicnode.com:443'])]), meta, ['subscribe', 'pay']);
    expect(a.result).toBe('FAIL');
    expect(a.reasons.join(' ')).toMatch(/subscribe ran but no flow line/);
    expect(a.reasons.join(' ')).toMatch(/step pay printed no result/);
  });

  it('an ok step needs a tunnelled TCP line: a DNS answer alone is not evidence of a request', () => {
    const s = [step('subscribe', 0, 60, ['opbnb-testnet.publicnode.com:443'])];
    const a = assembleAgent(run([line(1, 'opbnb-testnet.publicnode.com', 53)]), printed(s), meta, ['subscribe']);
    expect(a.result).toBe('FAIL');
    expect(a.reasons.join(' ')).toMatch(/subscribe says ok but no tunnelled TCP line/);
  });

  it('redecide: a connection logged after the stage read the log is matched from flows.jsonl, and the file says it was reassembled', () => {
    const s = [step('subscribe', 0, 60, ['opbnb-testnet.publicnode.com:443'])];
    const dns = line(1, 'opbnb-testnet.publicnode.com', 53);
    const a = assembleAgent(run([dns]), printed(s), meta, ['subscribe']);
    expect(a.result).toBe('FAIL');
    const late = { ...line(2, 'opbnb-testnet.publicnode.com', 443), seq: dns.seq + 5 };
    const after = line(500, 'example.org', 443);
    const b = redecideAgent(a, [dns, late, after], iso(T0 + 1000));
    expect(b.steps[0]?.flow_ids).toEqual([dns.id, late.id]);
    expect(b.result).toBe('PASS');
    expect(b.reassembled).toBe(true);
    expect(b.flows.total).toBe(2);
  });

  it('redecide recomputes the summary from the steps, so a changed summary in the file does not survive', () => {
    const s = [step('subscribe', 0, 60, ['opbnb-testnet.publicnode.com:443'])];
    const a = assembleAgent(run([line(1, 'opbnb-testnet.publicnode.com', 443)]), printed(s), meta, ['subscribe']);
    const tampered = { ...a, summary: { ...a.summary, ok: a.summary.ok + 5 } };
    expect(redecideAgent(tampered, [line(1, 'opbnb-testnet.publicnode.com', 443)], iso(T0 + 1000)).summary).toEqual(a.summary);
  });

  it('redecide keeps the first decision under the current rule, and a second redecide neither changes it nor repeats the note', () => {
    const s = [step('subscribe', 0, 60, ['opbnb-testnet.publicnode.com:443'])];
    const dns = line(1, 'opbnb-testnet.publicnode.com', 53);
    // A file written before the rule "an ok step needs a tunnelled TCP line": it said PASS.
    const old = { ...assembleAgent(run([dns]), printed(s), meta, ['subscribe']), result: 'PASS' as const, reasons: [] };
    const late = { ...line(2, 'opbnb-testnet.publicnode.com', 443), seq: dns.seq + 5 };
    const b = redecideAgent(old, [dns, late], iso(T0 + 1000));
    expect(b.result).toBe('PASS');
    expect(b.first_decision).toEqual({
      result: 'FAIL',
      reasons: ['step subscribe says ok but no tunnelled TCP line matches it'],
      recorded_result: 'PASS',
      decided_at: meta.finished,
      code_commit: 'c',
      flow_ids: { subscribe: [dns.id] },
    });
    const c = redecideAgent(b, [dns, late], iso(T0 + 2000));
    expect(c.first_decision).toEqual(b.first_decision);
    expect(c.note.match(/Re-matched/g)).toHaveLength(1);
    expect(c.redecided_at).toBe(iso(T0 + 2000));
  });

  it('redecide: a step from a later re-run (evidence after the report) whose lines are not in flows.jsonl keeps its recorded match, and says so', () => {
    const s = [step('mcp-reads', 0, 10, ['data-seed-prebsc-1-s1.binance.org:8545'])];
    const l1 = line(1, 'data-seed-prebsc-1-s1.binance.org', 8545);
    const a = assembleAgent(run([l1]), printed(s), meta, ['mcp-reads']);
    // evidence re-ran after flows.jsonl was written: its lines (seq 50 to 60) are not in the file.
    const ev = {
      ...step('evidence', 1000, 1100, ['data-seed-prebsc-1-s1.binance.org:8545']),
      flow_ids: [999],
      refused: [],
      other_flow_ids: [],
      dests: ['x:1'],
    };
    const withRerun = {
      ...a,
      steps: [...a.steps, ev],
      reruns: [
        {
          steps: ['evidence' as const],
          started: iso(T0 + 999),
          finished: iso(T0 + 1101),
          code_commit: 'c',
          code_dirty: false,
          flows: { total: 11, tunnelled: 11, refused: 0, unattributed: [], seq_from: 50, seq_to: 60 },
          outer_destinations: a.outer_destinations,
          result: 'PASS' as const,
          reasons: [],
        },
      ],
    };
    const b = redecideAgent(withRerun, [l1], iso(T0 + 2000));
    expect(b.result).toBe('PASS');
    expect(b.reasons).toEqual([]);
    expect(b.steps.find((x) => x.step === 'evidence')?.flow_ids).toEqual([999]);
    expect(b.steps.find((x) => x.step === 'mcp-reads')?.flow_ids).toEqual([l1.id]);
    expect(b.first_decision?.result).toBe('PASS');
    expect(b.note).toMatch(/evidence.*kept as recorded/);
    // When flows.jsonl does hold the re-run's lines, the step is re-matched from them like any other.
    const late = { ...line(1050, 'data-seed-prebsc-1-s1.binance.org', 8545), seq: 55 };
    const c = redecideAgent(withRerun, [l1, late], iso(T0 + 2000));
    expect(c.steps.find((x) => x.step === 'evidence')?.flow_ids).toEqual([late.id]);
    expect(c.note).not.toMatch(/kept as recorded/);
  });

  it('FAIL when the outer capture is empty or tcpdump could not read it', () => {
    const s = [step('mcp-reads', 0, 10, ['data-seed-prebsc-1-s1.binance.org:8545'])];
    const bad = { ...outer(), destinations: [], capture: { read_exit: 1, packets: 0, ok: false, error: 'tcpdump -r exit 1: truncated dump file' } };
    const a = assembleAgent(run([line(1, 'data-seed-prebsc-1-s1.binance.org', 8545)], bad), printed(s), meta, ['mcp-reads']);
    expect(a.result).toBe('FAIL');
    expect(a.reasons.join(' ')).toMatch(/outer capture.*truncated/);
  });

  it("this machine's address never reaches the file, and is not hashed either", () => {
    const DIRECT = '81.2.69.160';
    const s = [step('mcp-reads', 0, 10, ['data-seed-prebsc-1-s1.binance.org:8545'])];
    s[0]!.reason = `bound from ${DIRECT}`;
    const a = assembleAgent(run([line(1, 'data-seed-prebsc-1-s1.binance.org', 8545)]), printed(s), meta, ['mcp-reads']);
    const text = sanitize(JSON.stringify(a), scrubber([line(1, 'x', 443)], outer(), [DIRECT]));
    expect(text).not.toContain(DIRECT);
    expect(text).toContain('203.0.113.7');
    expect(text).toContain('85.17.179.216');
  });
});

describe('reading the flow log after the box exits', () => {
  it('waits until no new line has come for the quiet time, so a relay that ends late is included', async () => {
    const clock = { t: 0 };
    let calls = 0;
    const d = {
      control: {
        request: async () => {
          calls++;
          const ls = [line(1, 'a', 443, { seq: 11 })];
          if (clock.t >= 4000) ls.push(line(2, 'b', 443, { seq: 12 }));
          return { status: 200, body: ls.map((l) => JSON.stringify(l)).join('\n') };
        },
      },
      now: () => clock.t,
      sleep: async (ms: number) => {
        clock.t += ms;
      },
    };
    const r = await settledFlows(d as never, 10);
    expect(r.settled).toBe(true);
    expect(r.flows.map((l) => l.seq)).toEqual([11, 12]);
    expect(clock.t).toBeGreaterThanOrEqual(4000 + 12_000);
    expect(calls).toBeGreaterThan(3);
  });
});

describe('the key', () => {
  it('goes to the box by name only: no value on the docker command line', () => {
    const args = boxArgs({ root: '/r', stateDir: '/s' } as never, {
      name: 'a',
      mounts: [],
      passByName: ['AIRLOCK_AGENT_PK'],
      env: {},
      argv: ['node', 'x'],
      timeoutMs: 1,
    });
    expect(args).toContain('AIRLOCK_AGENT_PK');
    expect(args.join(' ')).not.toMatch(/AIRLOCK_AGENT_PK=/);
    expect(args.join(' ')).not.toContain(KEY.slice(2));
  });
});

describe('host and box agree', () => {
  it('on the step order and the redaction rule', () => {
    expect(HOST_ORDER).toEqual(BOX_ORDER);
    const t = `x ${KEY} y ${KEY.slice(2).toUpperCase()}`;
    expect(hostRedactor(KEY)(t)).toBe(boxRedactor(KEY)(t));
  });
});
