// The in-box sampler's loop and the committed flow-log slice.

import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { sample } from '../box/latency.ts';
import type { Spec } from '../box/latency.ts';
import { writeFlowSlice } from '../src/report.js';
import { redactor } from '@airlock/agent';

const spec = (want: number, cap: number): Spec => ({ flows: [], want, cap, timeoutMs: 50, pauseMs: 0, echo: [] });

describe('sampler', () => {
  it('collects until `want` successes, every attempt recorded, timeouts flagged', async () => {
    let n = 0;
    const got = await sample(
      'f',
      async (signal) => {
        n++;
        if (n % 3 === 0) await new Promise((_, rej) => signal.addEventListener('abort', () => rej(new Error('aborted'))));
        if (n % 3 === 1) throw new Error('ECONNRESET');
      },
      spec(4, 60),
      () => {},
    );
    expect(got.filter((s) => s.ok)).toHaveLength(4);
    expect(got.length).toBe(n);
    expect(got.some((s) => s.timeout)).toBe(true);
    expect(got.find((s) => !s.ok && !s.timeout)?.error).toMatch(/ECONNRESET/);
  });

  it('stops at the cap with fewer successes', async () => {
    const got = await sample(
      'f',
      async () => Promise.reject(new Error('down')),
      spec(20, 5),
      () => {},
    );
    expect(got).toHaveLength(5);
    expect(got.every((s) => !s.ok)).toBe(true);
  });
});

describe('flows.jsonl', () => {
  it('takes the seq range, in seq order, and never writes the direct address', () => {
    const dir = mkdtempSync(join(tmpdir(), 'airlock-fl-'));
    const log = join(dir, 'flows.jsonl.src');
    const l = (seq: number, ip: string) =>
      JSON.stringify({
        t: '2026-12-21T00:00:00Z',
        id: seq,
        seq,
        proto: 'tcp',
        via: 'transparent',
        host: 'x',
        ip,
        port: 443,
        verdict: 'tunnelled',
        reason: null,
        note: ip,
      });
    writeFileSync(log, [l(1, '1.1.1.1'), l(3, '81.2.69.160'), l(2, '15.197.198.189'), l(9, '8.8.8.8')].join('\n'));
    expect(writeFlowSlice(log, dir, 2, 5, ['81.2.69.160'])).toBe(2);
    const out = readFileSync(join(dir, 'flows.jsonl'), 'utf8').trim().split('\n');
    expect(out.map((x) => (JSON.parse(x) as { seq: number }).seq)).toEqual([2, 3]);
    expect(out.join('\n')).not.toContain('81.2.69.160');
    expect(out.join('\n')).toContain('15.197.198.189');
  });

  it('a key in the environment is redacted from the slice too', () => {
    const KEY = 'ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
    const dir = mkdtempSync(join(tmpdir(), 'airlock-fl-'));
    const log = join(dir, 'src.jsonl');
    writeFileSync(
      log,
      JSON.stringify({
        t: 'x',
        id: 1,
        seq: 1,
        proto: 'dns',
        via: 'dns',
        host: `${KEY.slice(0, 40)}.${KEY.slice(40)}`,
        ip: null,
        port: 53,
        verdict: 'refused',
        reason: 'x',
        note: `0x${KEY}`,
      }),
    );
    writeFlowSlice(log, dir, 1, 1, [], redactor(`0x${KEY}`));
    expect(readFileSync(join(dir, 'flows.jsonl'), 'utf8')).not.toContain(KEY);
  });
});
