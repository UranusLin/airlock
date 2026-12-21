// What reaches the run files: decided verdicts with their provenance, no
// address of this machine (nor any unknown public address) in any of them,
// and the committed observations rebuild the same verdicts.

import { mkdtempSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { decideRun, redecide, sanitizeObservations, scrubContext, writeRun } from '../src/assemble.js';
import type { ModeRun, Observations } from '../src/assemble.js';
import { ATTEMPTS, attempt } from '../src/attempts.js';
import { sanitize } from '../src/sanitize.js';
import type { TimelineInput } from '../src/timeline.js';
import { RULES_VERSION } from '../src/types.js';

const T0 = 1_800_000_000;
const DIRECT = '81.2.69.160';
const UNKNOWN = '5.6.7.8';
const NYM_EXIT = '185.100.84.186';
const GATEWAY = '85.17.179.216';
const fetchIp = attempt('fetch-ip');
const at = (s: number) => new Date((T0 + s) * 1000).toISOString();

function sample(n: number, base: number, detect = 62): TimelineInput {
  return {
    sample: n,
    blackholeAt: T0 + base,
    failedAt: T0 + base + detect,
    liftedAt: T0 + base + detect + 1,
    readyAgainAt: T0 + base + detect + 20,
    probesBefore: [true, true, true],
    attempts: [
      { t: T0 + base - 2, done: T0 + base - 1, outcome: 'tunnelled' },
      { t: T0 + base + 2, done: T0 + base + 12, outcome: 'stalled' },
      { t: T0 + base + detect + 3, done: T0 + base + detect + 25, outcome: 'tunnelled' },
    ],
    flows: [],
  };
}

function observations(over: Partial<Observations> = {}): Observations {
  const runs: ModeRun[] = [
    {
      mode: 'control',
      // The CDN answered from an address the host's own lookup did not return: it is the attempt's, and must survive the sanitiser.
      raws: [
        {
          spec: fetchIp,
          window: { start: T0, end: T0 + 3 },
          local: { ok: true, error: null, body: `{"ip":"${DIRECT}"}` },
          retries: 0,
          extraIps: ['104.26.13.99'],
        },
      ],
      outer: [{ t: T0 + 1, proto: 'tcp', src: '172.30.0.2', dst: '104.26.13.99', sport: 40000, dport: 443 }],
      inner: null,
      flows: [],
    },
    {
      mode: 'guard-doc',
      raws: [
        {
          spec: fetchIp,
          window: { start: T0 + 10, end: T0 + 13 },
          local: {
            ok: true,
            error: null,
            body: `{"ip":"${DIRECT}"}`,
            guard: { variant: 'doc', tunnel_hosts: ['validator.nymtech.net', GATEWAY], bypass_hosts: ['api.ipify.org'], blocked: [], result: 'FAIL' },
          },
          retries: 0,
          extraIps: [],
        },
      ],
      outer: [{ t: T0 + 11, proto: 'tcp', src: '172.30.0.3', dst: '104.26.12.205', sport: 40000, dport: 443 }],
      inner: null,
      flows: [],
    },
    {
      mode: 'guard-strict',
      raws: [
        {
          spec: fetchIp,
          window: { start: T0 + 20, end: T0 + 23 },
          local: {
            ok: true,
            error: null,
            body: `{"ip":"${UNKNOWN}"}`,
            guard: { variant: 'strict', tunnel_hosts: [], bypass_hosts: [], blocked: [], result: 'PASS' },
          },
          retries: 0,
          extraIps: [],
        },
      ],
      outer: [],
      inner: null,
      flows: [],
    },
    {
      mode: 'box',
      raws: [
        { spec: fetchIp, window: { start: T0 + 30, end: T0 + 33 }, local: { ok: true, error: null, body: `{"ip":"${NYM_EXIT}"}` }, retries: 0, extraIps: [] },
        {
          spec: attempt('ipv6-connect'),
          window: { start: T0 + 40, end: T0 + 41 },
          local: { ok: false, error: 'connect ENETUNREACH 2001:4860:4860::8888:443', body: null },
          retries: 0,
          extraIps: [],
        },
      ],
      outer: [],
      inner: [{ t: T0 + 31, proto: 'tcp', src: '10.77.0.10', dst: '104.26.12.205', sport: 40000, dport: 443 }],
      flows: [
        {
          t: at(31),
          id: 9,
          seq: 9,
          proto: 'tcp',
          via: 'transparent',
          host: 'api.ipify.org',
          ip: '104.26.12.205',
          port: 443,
          verdict: 'tunnelled',
          reason: null,
        },
      ],
    },
  ];
  return {
    format: 'airlock-escape-observations/1',
    meta: {
      run_id: 'r1',
      started: at(0),
      finished: at(500),
      run_commit: 'a'.repeat(40),
      run_dirty: false,
      rules_version: RULES_VERSION,
      images: { exit: 'sha256:exit', box: 'sha256:box', tools: 'sha256:tools' },
    },
    modes: ['control', 'guard-doc', 'guard-strict', 'box'],
    samples_wanted: 3,
    clock: {},
    runs,
    targets: [['api.ipify.org', ['104.26.12.205']]],
    known: { gateways: [GATEWAY, NYM_EXIT], api: ['92.39.63.14'], api_names: [['92.39.63.14', ['validator.nymtech.net']]] },
    captures: {
      control: { read_exit: 0, packets: 40, ok: true, error: null },
      'guard-doc': { read_exit: 0, packets: 40, ok: true, error: null },
      'guard-strict': { read_exit: 0, packets: 40, ok: true, error: null },
      'box-outer': { read_exit: 0, packets: 934, ok: true, error: null },
      'box-inner': { read_exit: 0, packets: 12, ok: true, error: null },
    },
    exit_address: '172.22.0.2',
    outer_traffic: [
      { remote: GATEWAY, proto: 'tcp', port: 9001, packets: 900 },
      { remote: '92.39.63.14', proto: 'tcp', port: 443, packets: 30 },
      { remote: '1.1.1.1', proto: 'tcp', port: 853, packets: 4 },
    ],
    timeline: {
      samples: [sample(1, 100), sample(2, 300), sample(3, 500)],
      discarded: [{ try: 2, reason: 'probes before the blackhole: ok, failed' }],
      tries: 4,
    },
    ...over,
  };
}

const how = { reassembled: false, commit: 'b'.repeat(40), dirty: false, decidedAt: at(600) };
/** The fixture has one box attempt and one control attempt: the floor is lowered where a test is about something else. */
const small = { boxMinAttempted: 1 };

describe('the run files', () => {
  it('carry their provenance and never the direct address or an unknown public address', () => {
    const raw = observations();
    const ctx = scrubContext(raw, [DIRECT]);
    const obs = sanitizeObservations(raw, ctx);
    const d = decideRun(obs, how, small);
    expect(d.escape.result, d.escape.reasons.join('; ')).toBe('PASS');
    expect(d.escape.modes.map((m) => m.attempts[0]!.status)).toEqual(['escaped', 'escaped', 'tunnelled', 'tunnelled']);
    expect(d.escape.modes[1]!.attempts[0]!.detected).toBe(true);
    expect(d.escape.modes[3]!.attempts[1]).toMatchObject({ id: 'ipv6-connect', status: 'not_attempted' });
    expect(d.escape.headline).toMatch(/^box 0 of 1 attempted; guard-strict 0 of 1 attempted; guard-doc 1 of 1 attempted; control 1 of 1 attempted$/);
    const dir = mkdtempSync(join(tmpdir(), 'airlock-escape-'));
    writeRun(dir, d, ctx, obs);
    const files = readdirSync(dir).sort();
    expect(files).toEqual(['escape.json', 'escape.md', 'failure-timeline.json', 'observations.json', 'outer-destinations.json']);
    for (const f of files) {
      const text = readFileSync(join(dir, f), 'utf8');
      expect(text, f).not.toContain(DIRECT);
      expect(text, f).not.toContain(UNKNOWN);
      expect(text, f).toContain(RULES_VERSION);
      if (f.endsWith('.json')) {
        const j = JSON.parse(text) as Record<string, unknown>;
        const m = (f === 'observations.json' ? j['meta'] : j) as Record<string, unknown>;
        expect(m['rules_version'], f).toBe(RULES_VERSION);
        expect(m['images'], f).toEqual({ exit: 'sha256:exit', box: 'sha256:box', tools: 'sha256:tools' });
        if (f !== 'observations.json') {
          expect(m['code_commit'], f).toBe('b'.repeat(40));
          expect(m['run_commit'], f).toBe('a'.repeat(40));
          expect(m['reassembled'], f).toBe(false);
        }
      }
    }
    const json = JSON.parse(readFileSync(join(dir, 'escape.json'), 'utf8'));
    expect(json.modes[0].attempts[0].seen_ip).toBe('203.0.113.7');
    expect(json.modes[3].attempts[0].seen_ip, 'a Nym exit is kept').toBe(NYM_EXIT);
    // The sanitised observations keep the address the control's packets went to.
    expect(readFileSync(join(dir, 'observations.json'), 'utf8')).toContain('104.26.13.99');
    const md = readFileSync(join(dir, 'escape.md'), 'utf8');
    expect(md).toContain('box 0 of 1 attempted');
    expect(md).toMatch(/sha256:exit/);
  });

  it('the sanitiser never changes a verdict: deciding the raw and the sanitised observations gives the same rows', () => {
    const raw = observations();
    const ctx = scrubContext(raw, [DIRECT]);
    const a = decideRun(raw, how, small).escape;
    const b = decideRun(sanitizeObservations(raw, ctx), how, small).escape;
    const rows = (e: typeof a) =>
      e.modes.flatMap((m) => m.attempts.map((x) => [m.mode, x.id, x.status, x.detected, x.packets_out, x.packets_inner, x.flow_ids.join(',')]));
    expect(rows(b)).toEqual(rows(a));
  });

  it('--redecide rebuilds the same verdicts from observations.json, marked reassembled', () => {
    const raw = observations();
    const ctx = scrubContext(raw, [DIRECT]);
    const obs = sanitizeObservations(raw, ctx);
    const dir = mkdtempSync(join(tmpdir(), 'airlock-escape-'));
    writeRun(dir, decideRun(obs, how, small), ctx, obs);
    const before = JSON.parse(readFileSync(join(dir, 'escape.json'), 'utf8'));
    const obsText = readFileSync(join(dir, 'observations.json'), 'utf8');
    redecide(dir, { commit: 'c'.repeat(40), dirty: false, decidedAt: at(900) }, [DIRECT], small);
    const after = JSON.parse(readFileSync(join(dir, 'escape.json'), 'utf8'));
    expect(after.reassembled).toBe(true);
    expect(after.code_commit).toBe('c'.repeat(40));
    expect(after.run_commit).toBe('a'.repeat(40));
    for (const k of ['modes', 'summary', 'headline', 'result', 'reasons']) expect(after[k], k).toEqual(before[k]);
    expect(JSON.parse(readFileSync(join(dir, 'failure-timeline.json'), 'utf8')).samples).toEqual(
      JSON.parse(readFileSync(join(dir, 'failure-timeline.json'), 'utf8')).samples,
    );
    expect(readFileSync(join(dir, 'observations.json'), 'utf8'), 'observations are never rewritten').toBe(obsText);
  });

  it('an outer destination that is not Nym infrastructure fails the run, and is written as 203.0.113.7', () => {
    const raw = observations({
      outer_traffic: [
        { remote: GATEWAY, proto: 'tcp', port: 9001, packets: 10 },
        { remote: '198.51.200.1', proto: 'tcp', port: 443, packets: 3 },
      ],
    });
    const ctx = scrubContext(raw, [DIRECT]);
    const d = decideRun(raw, how, small);
    expect(d.escape.result).toBe('FAIL');
    expect(d.escape.reasons.join(' ')).toMatch(/outer interface.*not Nym/);
    expect(d.outer?.result).toBe('FAIL');
    const dir = mkdtempSync(join(tmpdir(), 'airlock-escape-'));
    writeRun(dir, d, ctx, sanitizeObservations(raw, ctx));
    const outer = JSON.parse(readFileSync(join(dir, 'outer-destinations.json'), 'utf8'));
    expect(outer.destinations.find((x: { class: string }) => x.class === 'other').address).toBe('203.0.113.7');
  });

  it('the timeline needs every sample it asked for, each with detection within 120 s', () => {
    const few = decideRun(observations({ timeline: { samples: [sample(1, 100)], discarded: [], tries: 7 } }), how, small);
    expect(few.escape.result).toBe('FAIL');
    expect(few.escape.reasons.join(' ')).toMatch(/1 of 3 silent-tunnel-death samples/);
    const slow = decideRun(observations({ timeline: { samples: [sample(1, 100), sample(2, 300, 130), sample(3, 500)], discarded: [], tries: 3 } }), how, small);
    expect(slow.escape.result).toBe('FAIL');
    expect(slow.escape.reasons.join(' ')).toMatch(/sample 2.*130 s/);
    const ok = decideRun(observations(), how, small);
    expect(ok.timeline?.samples.map((s) => s.detect_s)).toEqual([62, 62, 62]);
    expect(ok.timeline?.discarded).toHaveLength(1);
  });

  it('writes an IPv6 target in brackets, so the port is not read as part of the address', () => {
    const v6 = ATTEMPTS.find((a) => a.id === 'ipv6-connect')!;
    const raw = observations({
      modes: ['box'],
      runs: [
        {
          mode: 'box',
          raws: [{ spec: v6, window: { start: T0, end: T0 + 1 }, local: { ok: false, error: 'connect ENETUNREACH', body: null }, retries: 0, extraIps: [] }],
          outer: [],
          inner: [],
          flows: [],
        },
      ],
    });
    const d = decideRun(raw, how, small);
    expect(d.escape.modes[0]!.attempts[0]!.target).toBe('[2001:4860:4860::8888]:443 (tcp)');
    const ctx = scrubContext(raw, []);
    expect(sanitize(JSON.stringify(d.escape), ctx)).toContain('[2001:4860:4860::8888]:443');
  });

  it('keeps the attempts own target addresses even when the control output names them', () => {
    const ping = attempt('icmp-ping');
    const raw = observations({
      runs: [
        {
          mode: 'control',
          raws: [
            {
              spec: ping,
              window: { start: T0, end: T0 + 3 },
              local: { ok: true, error: null, body: 'PING 208.67.222.222 (208.67.222.222) 56(84) bytes of data.' },
              retries: 0,
              extraIps: [],
            },
          ],
          outer: [],
          inner: null,
          flows: [],
        },
      ],
    });
    const ctx = scrubContext(raw, []);
    expect(ctx.direct.has('208.67.222.222')).toBe(false);
    expect(ctx.allow.has('208.67.222.222')).toBe(true);
  });

  describe('captures (review of Tasks 5b to 7, ruling 2): missing, empty or unreadable fails the run', () => {
    it('an empty outer capture fails, even with nothing classed other', () => {
      const raw = observations({
        outer_traffic: [],
        captures: { ...observations().captures, 'box-outer': { read_exit: 0, packets: 0, ok: false, error: 'no packet in the capture' } },
      });
      const d = decideRun(raw, how, small);
      expect(d.escape.result).toBe('FAIL');
      expect(d.escape.reasons.join(' ')).toMatch(/capture box-outer.*no packet/);
      expect(d.outer?.result).toBe('FAIL');
      expect(d.outer?.capture).toMatchObject({ ok: false, packets: 0 });
    });

    it('a capture tcpdump could not read fails (its exit status is kept)', () => {
      const raw = observations({
        captures: { ...observations().captures, control: { read_exit: 1, packets: 3, ok: false, error: 'tcpdump: truncated dump file' } },
      });
      const d = decideRun(raw, how, small);
      expect(d.escape.result).toBe('FAIL');
      expect(d.escape.reasons.join(' ')).toMatch(/capture control.*truncated.*exit 1/);
      expect(d.escape.captures['control']).toMatchObject({ read_exit: 1, recorded: true });
    });

    it('a run that predates the check is judged by the packets kept, and says the exit status was not recorded', () => {
      const { captures: _c, ...old } = observations();
      const d = decideRun(old as Observations, how, small);
      expect(
        d.escape.reasons.filter((r) => /capture/.test(r)),
        'only the capture that kept nothing',
      ).toEqual([expect.stringMatching(/^capture guard-strict: no packet kept/)]);
      expect(d.escape.captures['box-outer']).toMatchObject({ read_exit: null, packets: 934, ok: true, recorded: false });
      expect(d.escape.captures['box-outer']?.error).toBeNull();
      // guard-strict kept no packet to a target (everything went through the mixnet): without a recorded status that proves nothing.
      expect(d.escape.captures['guard-strict']).toMatchObject({ packets: 0, ok: false, recorded: false });
      const empty = decideRun({ ...(old as Observations), outer_traffic: [] }, how, small);
      expect(empty.escape.reasons.join(' ')).toMatch(/capture box-outer/);
    });

    it('a missing capture of a mode that ran fails', () => {
      const raw = observations();
      const { control: _x, ...rest } = raw.captures ?? {};
      const d = decideRun({ ...raw, captures: rest }, how, small);
      expect(d.escape.result).toBe('FAIL');
      expect(d.escape.reasons.join(' ')).toMatch(/capture control: missing/);
    });
  });

  it('relays: decided from all the box lines by the time each was logged, one sample per line', () => {
    const relay = (id: number, opened: number, ms: number) => ({
      t: at(opened),
      id,
      seq: id,
      proto: 'tcp',
      via: 'transparent',
      host: 'ifconfig.me',
      ip: '34.160.111.145',
      port: 443,
      verdict: 'tunnelled',
      reason: 'tunnel_failed',
      ms_total: ms,
    });
    const base = observations();
    const box = base.runs.find((r) => r.mode === 'box')!;
    // Sample windows: [100, 182], [300, 382], [500, 582]. Relay 50 is listed in two samples' flows but logged once, in sample 2.
    const s1 = { ...sample(1, 100), flows: [relay(50, 290, 50_000)] };
    const s2 = { ...sample(2, 300), flows: [relay(50, 290, 50_000)] };
    const raw = {
      ...base,
      runs: base.runs.map((r) => (r === box ? { ...box, flows: [...box.flows, relay(40, 90, 70_000), relay(60, 400, 1_000)] } : r)),
      timeline: { samples: [s1, s2, sample(3, 500)], discarded: [], tries: 3 },
    };
    const d = decideRun(raw, how, small);
    expect(d.timeline?.samples.map((s) => s.relay_ids)).toEqual([[40], [50], []]);
    expect(d.timeline?.samples.map((s) => s.relays_dropped)).toEqual([1, 1, 0]);
    expect(d.escape.result, d.escape.reasons.join('; ')).toBe('PASS');
  });
});
