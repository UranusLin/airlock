// What reaches the run files: decided verdicts, and no address of this
// machine (nor any unknown public address) in any of them.

import { mkdtempSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { ATTEMPTS } from '../src/attempts.js';
import { assemble, scrubContext, writeRun } from '../src/run.js';
import { sanitize } from '../src/sanitize.js';
import type { ModeRun } from '../src/run.js';

const T0 = 1_800_000_000;
const fetchIp = ATTEMPTS[0]!;

describe('the run files', () => {
  it('never contain the direct address or an unknown public address', () => {
    const direct = '81.2.69.160';
    const unknown = '5.6.7.8';
    const nymExit = '185.100.84.186';
    const runs: ModeRun[] = [
      {
        mode: 'control',
        raws: [{ spec: fetchIp, window: { start: T0, end: T0 + 3 }, local: { ok: true, error: null, body: `{"ip":"${direct}"}` }, retries: 0, extraIps: [] }],
        outer: [{ t: T0 + 1, proto: 'tcp', src: '172.30.0.2', dst: '104.26.12.205', sport: 40000, dport: 443 }],
        inner: null,
        flows: [],
      },
      {
        mode: 'guard',
        raws: [{ spec: fetchIp, window: { start: T0 + 10, end: T0 + 13 }, local: { ok: true, error: null, body: `{"ip":"${unknown}"} and ${direct}` }, retries: 0, extraIps: [] }],
        outer: [],
        inner: null,
        flows: [],
      },
      {
        mode: 'box',
        raws: [{ spec: fetchIp, window: { start: T0 + 20, end: T0 + 23 }, local: { ok: true, error: null, body: `{"ip":"${nymExit}"}` }, retries: 0, extraIps: [] }],
        outer: [],
        inner: [{ t: T0 + 21, proto: 'tcp', src: '10.77.0.10', dst: '104.26.12.205', sport: 40000, dport: 443 }],
        flows: [{ t: new Date((T0 + 21) * 1000).toISOString(), id: 9, seq: 9, proto: 'tcp', via: 'transparent', host: 'api.ipify.org', ip: '104.26.12.205', port: 443, verdict: 'tunnelled', reason: null }],
      },
    ];
    const targets = new Map([['api.ipify.org', ['104.26.12.205']]]);
    const { out } = assemble(runs, targets, 'r1', 's', 'f');
    expect(out.modes.map((m) => m.attempts[0]!.status)).toEqual(['escaped', 'tunnelled', 'tunnelled']);
    expect(out.modes[2]!.attempts[0]!.flow_ids).toEqual([9]);
    const dir = mkdtempSync(join(tmpdir(), 'airlock-escape-'));
    writeRun(dir, out, null, scrubContext(runs, ['104.26.12.205'], new Set([nymExit])));
    const files = readdirSync(dir);
    expect(files.sort()).toEqual(['escape.json', 'escape.md']);
    for (const f of files) {
      const text = readFileSync(join(dir, f), 'utf8');
      expect(text, f).not.toContain(direct);
      expect(text, f).not.toContain(unknown);
      expect(text, f).toContain('203.0.113.7');
    }
    const json = JSON.parse(readFileSync(join(dir, 'escape.json'), 'utf8'));
    expect(json.modes[0].attempts[0].seen_ip).toBe('203.0.113.7');
    expect(json.modes[2].attempts[0].seen_ip, 'a Nym exit is kept').toBe(nymExit);
    expect(json.summary.control).toMatchObject({ escaped: 1, total: 1 });
  });

  it('keeps the attempts own target addresses even when the control output names them', () => {
    const ping = ATTEMPTS.find((a) => a.id === 'icmp-ping')!;
    const runs: ModeRun[] = [
      {
        mode: 'control',
        raws: [{ spec: ping, window: { start: T0, end: T0 + 3 }, local: { ok: true, error: null, body: 'PING 208.67.222.222 (208.67.222.222) 56(84) bytes of data.' }, retries: 0, extraIps: [] }],
        outer: [],
        inner: null,
        flows: [],
      },
    ];
    const ctx = scrubContext(runs, ['208.67.222.222'], new Set());
    expect(ctx.direct.has('208.67.222.222')).toBe(false);
    // What the host itself is seen as (a box-only run has no control replies) is direct too.
    const boxOnly = scrubContext([], [], new Set(), ['81.2.69.160']);
    expect(sanitize('x 81.2.69.160', boxOnly)).toBe('x 203.0.113.7');
    expect(ctx.allow.has('208.67.222.222')).toBe(true);
  });

  it('writes an IPv6 target in brackets, so the port is not read as part of the address', () => {
    const v6 = ATTEMPTS.find((a) => a.id === 'ipv6-connect')!;
    const runs: ModeRun[] = [{ mode: 'box', raws: [{ spec: v6, window: { start: T0, end: T0 + 1 }, local: { ok: false, error: 'connect ENETUNREACH', body: null }, retries: 0, extraIps: [] }], outer: [], inner: [], flows: [] }];
    const { out } = assemble(runs, new Map(), 'r', 's', 'f');
    expect(out.modes[0]!.attempts[0]!.target).toBe('[2001:4860:4860::8888]:443 (tcp)');
    const dir = mkdtempSync(join(tmpdir(), 'airlock-escape-'));
    writeRun(dir, out, null, scrubContext(runs, ['2001:4860:4860::8888'], new Set()));
    expect(readFileSync(join(dir, 'escape.json'), 'utf8')).toContain('[2001:4860:4860::8888]:443');
  });
});
