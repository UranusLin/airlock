import { describe, expect, it } from 'vitest';

import { addressesBy, compare, flowSummary, gatewayOf, outerVerdict, parseIdLines, renderIdentities } from '../src/identities.js';
import type { IdentitiesFile, IdRun, IdTry, IdTunnel } from '../src/identities.js';
import { NOTES } from '../src/identities.js';
import type { OuterSummary } from '@airlock/agent';

function tryOf(kind: 'echo' | 'rpc', ok: boolean, answer: string | null, n = 1): IdTry {
  return {
    kind,
    url: 'u',
    n,
    t: '2026-12-21T00:00:00.000Z',
    ms: 900,
    ok,
    curl: ok ? 0 : 28,
    http: ok ? 200 : null,
    answer,
    error: ok ? null : 'curl 28: timeout',
  };
}

const OUTER = {
  interface: "exit's outer interface, for the whole run",
  destinations: [
    {
      address: '5.6.7.8',
      class: 'nym-gateway',
      packets: 40,
      ports: ['tcp/9000'],
      identified_by: "an address in the Nym API's node directory; port 9000",
      shared_hosting: false,
    },
  ],
  by_class: { 'nym-gateway': 1, 'nym-api': 0, 'nym-client-resolver': 0, other: 0 },
  other: [],
  shared_hosting: [],
  capture: { read_exit: 0, packets: 40, ok: true, error: null },
  result: 'PASS' as const,
} satisfies IdRun['outer'] & OuterSummary;

function run(label: string, identity: string | null, tries: IdTry[]): IdRun {
  return {
    label,
    identity,
    exit_code: 0,
    routes: [],
    noproxy: identity ? { target: 'https://1.1.1.1', curl: 7, ms: 1, error: 'no route' } : null,
    nolabel: identity ? { target: 'https://api.ipify.org', curl: 56, http_connect: 407, ms: 3, error: 'CONNECT tunnel failed, response 407' } : null,
    tries,
    flows: { lines: 1, tunnelled: 1, refused: 0, on_own_tunnel: 1, elsewhere: 0, identity_required: identity ? 1 : 0, refused_lines: [], flow_seqs: [1] },
    outer: OUTER,
  };
}

function tunnel(label: string, gateway: string | null): IdTunnel {
  return {
    label,
    identity: label === 'default' ? null : label,
    ready: true,
    wait_error: null,
    setup_ms: 20000,
    first_probe_ms: 5000,
    total_ms: 25000,
    builds: 1,
    build_failures: 0,
    ipr_connected: gateway ? `c.k@${gateway}` : null,
    gateway,
    at_end: { state: 'ready', builds: 1, build_failures: 0, error: null, ipr_connected: null },
  };
}

function file(runs: IdRun[], tunnels: IdTunnel[]): IdentitiesFile {
  const addresses = addressesBy(runs);
  return {
    format: 'airlock-identities/2',
    builds_outer: null,
    run_id: 'r',
    started: 's',
    finished: 'f',
    settings: {
      labels: ['a', 'b'],
      tries: 3,
      timeout_s: 40,
      pause_ms: 1000,
      echo: 'https://api.ipify.org',
      rpc: 'https://rpc',
      ready_wait_ms: 1,
      client: 'curl',
    },
    tunnels,
    runs,
    addresses,
    in_directory: Object.fromEntries(
      Object.values(addresses)
        .flat()
        .map((a) => [a, true]),
    ),
    comparison: compare(addresses, tunnels, ['a', 'b']),
    notes: NOTES,
    seq_from: 1,
    seq_to: 2,
    code_commit: 'c',
    code_dirty: false,
  };
}

describe('identities check', () => {
  it('reads the box program lines and ignores the rest', () => {
    const p = parseIdLines([
      'ROUTE {"routes":["10.77.0.0/24 dev eth0"],"identity":"a"}',
      'NOPROXY {"target":"https://1.1.1.1","curl":7,"ms":2,"error":"x"}',
      `TRY ${JSON.stringify(tryOf('echo', true, '1.2.3.4'))}`,
      'noise',
      'TRY {broken',
    ]);
    expect(p.routes).toEqual(['10.77.0.0/24 dev eth0']);
    expect(p.noproxy?.curl).toBe(7);
    expect(p.tries).toHaveLength(1);
  });

  it('reads the unlabelled request the box makes through the proxy', () => {
    const p = parseIdLines(['NOLABEL {"target":"https://api.ipify.org","curl":56,"http_connect":407,"ms":3,"error":"x"}']);
    expect(p.nolabel).toEqual({ target: 'https://api.ipify.org', curl: 56, http_connect: 407, ms: 3, error: 'x' });
  });

  it('counts identity_required refusals apart (refused, not carried anywhere) and lists every refusal with its logged reason', () => {
    const l = (seq: number, over: Record<string, unknown>) => ({
      t: 't',
      id: seq,
      seq,
      proto: 'tcp',
      via: 'connect',
      host: 'api.ipify.org',
      ip: null,
      port: 443,
      verdict: 'tunnelled',
      reason: null,
      bytes_up: 1,
      bytes_down: 1,
      ms_connect: 1,
      ms_total: 1,
      ...over,
    });
    const s = flowSummary(
      [
        l(1, { identity: 'a' }),
        l(2, { verdict: 'refused', reason: 'identity_required' }),
        l(3, { identity: 'a', verdict: 'refused', reason: 'resolve_failed' }),
      ] as never,
      'a',
    );
    expect(s).toMatchObject({ lines: 3, tunnelled: 1, refused: 2, on_own_tunnel: 2, elsewhere: 0, identity_required: 1 });
    expect(s.refused_lines).toEqual([
      { seq: 2, via: 'connect', reason: 'identity_required', host: 'api.ipify.org', ip: null, port: 443 },
      { seq: 3, via: 'connect', reason: 'resolve_failed', host: 'api.ipify.org', ip: null, port: 443 },
    ]);
  });

  it('re-derives the outer verdict from the stored destinations and capture status', () => {
    expect(outerVerdict(OUTER)).toBe('PASS');
    expect(outerVerdict({ ...OUTER, destinations: [...OUTER.destinations, { ...OUTER.destinations[0]!, address: '9.9.9.1', class: 'other' }] })).toBe('FAIL');
    expect(outerVerdict({ ...OUTER, capture: { read_exit: 1, packets: 0, ok: false, error: 'unreadable' } })).toBe('FAIL');
    const { capture: _gone, ...noCapture } = OUTER;
    expect(outerVerdict(noCapture)).toBe('FAIL');
  });

  it('says what the flow-line check rests on, and shows the logged reason of a refusal and the outer check of each box run', () => {
    const t = [tunnel('default', 'GD'), tunnel('a', 'GA'), tunnel('b', 'GB')];
    const ra = run('a', 'a', [tryOf('echo', true, '5.5.5.5'), tryOf('echo', false, null, 2)]);
    ra.flows.refused_lines = [{ seq: 1729, via: 'connect', reason: 'resolve_failed', host: 'api.ipify.org', ip: null, port: 443 }];
    const md = renderIdentities(file([ra, run('b', 'b', [tryOf('echo', true, '6.6.6.6')]), run('default', null, [tryOf('echo', true, '7.7.7.7')])], t));
    expect(md).toContain("by exit's own log");
    expect(md).toContain('seq 1729: resolve_failed');
    expect(md).toMatch(/names no identity.*a: refused \(CONNECT answered 407\)/);
    expect(md).toMatch(/outer interface.*a: 1 destinations \(nym-gateway 1, nym-api 0, nym-client-resolver 0, other 0\), capture read \(40 packets\): PASS/);
  });

  it('counts a carried line on another tunnel as elsewhere', () => {
    const l = (seq: number, identity?: string) => ({
      t: 't',
      id: seq,
      seq,
      proto: 'tcp',
      via: 'connect',
      host: 'h',
      ip: '1.1.1.1',
      port: 443,
      verdict: 'tunnelled',
      reason: null,
      bytes_up: 1,
      bytes_down: 1,
      ms_connect: 1,
      ms_total: 1,
      ...(identity ? { identity } : {}),
    });
    const dns = { ...l(9), proto: 'dns' };
    const s = flowSummary([l(1, 'a'), l(2, 'a'), l(3), l(4, 'b'), dns] as never, 'a');
    expect(s).toMatchObject({ lines: 5, tunnelled: 4, on_own_tunnel: 2, elsewhere: 2 });
    expect(flowSummary([l(1), l(2, 'a')] as never, null)).toMatchObject({ on_own_tunnel: 1, elsewhere: 1 });
  });

  it('reports different addresses only when measured, and the same address when it is the same', () => {
    const t = [tunnel('default', 'GD'), tunnel('a', 'GA'), tunnel('b', 'GB')];
    const differ = file(
      [
        run('a', 'a', [tryOf('echo', true, '5.5.5.5'), tryOf('echo', false, null, 2)]),
        run('b', 'b', [tryOf('echo', true, '6.6.6.6')]),
        run('default', null, [tryOf('echo', true, '7.7.7.7')]),
      ],
      t,
    );
    expect(differ.comparison).toEqual({ identities_differ: true, shared_between_identities: [], shared_with_default: [], gateways_differ: true });
    const md = renderIdentities(differ);
    expect(md).toContain('in this run the echo saw a at 5.5.5.5 and b at 6.6.6.6: different');
    expect(md).not.toMatch(/unlinkable(?! is)/i);
    expect(md).toContain('1 of 2'); // the failed echo attempt is counted

    const same = file(
      [
        run('a', 'a', [tryOf('echo', true, '5.5.5.5')]),
        run('b', 'b', [tryOf('echo', true, '5.5.5.5')]),
        run('default', null, [tryOf('echo', true, '5.5.5.5')]),
      ],
      t,
    );
    expect(same.comparison.identities_differ).toBe(false);
    expect(same.comparison.shared_with_default).toEqual(['5.5.5.5']);
    expect(renderIdentities(same)).toContain('the same address for both identities (5.5.5.5)');

    const none = file([run('a', 'a', [tryOf('echo', false, null)]), run('b', 'b', [tryOf('echo', true, '6.6.6.6')])], t);
    expect(none.comparison.identities_differ).toBeNull();
    expect(renderIdentities(none)).toContain('not compared');
  });

  it('a tunnel that never went ready is shown as such, not as a measurement', () => {
    const bad: IdTunnel = {
      ...tunnel('b', null),
      ready: false,
      wait_error: 'not ready after 300 s (failed, probe_failed)',
      total_ms: null,
      setup_ms: null,
      first_probe_ms: null,
    };
    const f = file([run('a', 'a', [tryOf('echo', true, '5.5.5.5')])], [tunnel('a', 'GA'), bad]);
    const md = renderIdentities(f);
    expect(md).toContain('not ready: not ready after 300 s (failed, probe_failed)');
    expect(md).toContain('not run');
    expect(f.comparison.gateways_differ).toBeNull();
  });

  it('reads the gateway of a Nym address', () => {
    expect(gatewayOf('abc.def@GHI')).toBe('GHI');
    expect(gatewayOf(null)).toBeNull();
    expect(gatewayOf('nogateway')).toBeNull();
  });
});
