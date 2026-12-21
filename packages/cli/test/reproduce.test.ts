// pnpm reproduce: stage order, one run directory, the manifest after each
// stage, runs/latest as a pointer file, evidence only with a key, down
// whatever happens, and resuming from a stage without redoing earlier ones.

import { existsSync, lstatSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import type { Manifest } from '@airlock/report';

import { parseArgs } from '../src/args.js';
import { exitCodeOf, maxSeqOf, reproduce, StageFailed } from '../src/reproduce.js';
import type { ReproduceDeps, StageRunners } from '../src/reproduce.js';

function setup(over: Partial<StageRunners> = {}, key = false) {
  const out = mkdtempSync(join(tmpdir(), 'airlock-rep-'));
  const ran: string[] = [];
  let seq = 0;
  const step =
    (name: string, ret = 'ok') =>
    async () => {
      ran.push(name);
      seq += 5;
      return ret;
    };
  const runners: StageRunners = {
    up: async () => {
      ran.push('up');
      return { setup_ms: 8000, first_probe_ms: 4000, total_ms: 12000, generation: 1, at: 'x' };
    },
    escape: step('escape'),
    agent: step('agent'),
    measure: step('measure'),
    report: async (_id, from, to) => {
      ran.push(`report ${from}-${to}`);
      return { note: 'PASS, PASS, PASS, PASS', pass: true };
    },
    evidence: step('evidence'),
    down: step('down'),
    ...over,
  };
  let t = 1_800_000_000_000;
  const d: ReproduceDeps = { out, stateDir: join(out, '.state'), now: () => (t += 1000), err: () => {}, maxSeq: () => seq, key, runners };
  return { d, ran, out };
}

const manifest = (out: string, id: string) => JSON.parse(readFileSync(join(out, id, 'reproduce.json'), 'utf8')) as Manifest;

describe('reproduce', () => {
  it('runs every stage in order into one run directory and points runs/latest at it (a file, not a symlink)', async () => {
    const { d, ran, out } = setup();
    const m = await reproduce(d, { id: 'r1' });
    expect(ran).toEqual(['up', 'escape', 'agent', 'measure', 'report 1-15', 'down']);
    expect(Object.fromEntries(Object.entries(m.stages).map(([k, v]) => [k, v.status]))).toEqual({
      up: 'done',
      escape: 'done',
      agent: 'done',
      measure: 'done',
      report: 'done',
      evidence: 'skipped',
      down: 'done',
    });
    expect(m.stages.evidence.note).toMatch(/no key/);
    expect(m.tunnel_setup?.total_ms).toBe(12000);
    expect(m.stages.agent).toMatchObject({ seq_from: 6, seq_to: 10 });
    expect(lstatSync(join(out, 'latest')).isFile()).toBe(true);
    expect(readFileSync(join(out, 'latest'), 'utf8')).toBe('r1\n');
    expect(manifest(out, 'r1').finished).not.toBeNull();
    expect(existsSync(join(d.stateDir, 'reproduce-r1.log'))).toBe(true);
  });

  it('runs evidence only with a key', async () => {
    const { d, ran } = setup({}, true);
    await reproduce(d, { id: 'r2' });
    expect(ran).toContain('evidence');
  });

  it('a failing stage stops the run, is recorded, says how to resume, and down still runs', async () => {
    const { d, ran, out } = setup({
      measure: async () => {
        throw new Error('mixnet down');
      },
    });
    await expect(reproduce(d, { id: 'r3' })).rejects.toThrow(StageFailed);
    await expect(reproduce(setup({ measure: async () => Promise.reject(new Error('x')) }).d, { id: 'r3b' })).rejects.toThrow(
      /resume with: pnpm reproduce --from measure --run r3b/,
    );
    expect(ran).toEqual(['up', 'escape', 'agent', 'down']);
    const m = manifest(out, 'r3');
    expect(m.stages.measure).toMatchObject({ status: 'failed', note: 'mixnet down' });
    expect(m.stages.report.status).toBe('pending');
    expect(m.stages.down.status).toBe('done');
  });

  it('resumes from a stage without redoing the earlier ones; the flow slice still starts at the first stage', async () => {
    const first = setup({ measure: async () => Promise.reject(new Error('mixnet down')) });
    await expect(reproduce(first.d, { id: 'r4' })).rejects.toThrow();
    const again = setup();
    again.d.out = first.out;
    await reproduce(again.d, { id: 'r4', from: 'measure' });
    // down removed the first tunnel: a resume starts a new one first and records its setup.
    expect(again.ran).toEqual(['up', 'measure', 'report 1-5', 'down']); // from = the first stage's seq_from (1); to = now
    const m = manifest(first.out, 'r4');
    expect(m.stages.escape.status).toBe('done');
    expect(m.stages.measure.status).toBe('done');
  });

  it('a resume records the new tunnel as tunnel_setup and keeps the earlier one under resumes', async () => {
    const first = setup({ agent: async () => Promise.reject(new Error('mcp down')) });
    await expect(reproduce(first.d, { id: 'r6' })).rejects.toThrow();
    const again = setup({ up: async () => ({ setup_ms: 30000, first_probe_ms: 9000, total_ms: 39000, generation: 1, at: 'y' }) });
    again.d.out = first.out;
    const m = await reproduce(again.d, { id: 'r6', from: 'agent' });
    expect(m.tunnel_setup?.total_ms).toBe(39000);
    expect(m.resumes).toHaveLength(1);
    expect(m.resumes?.[0]).toMatchObject({ from: 'agent', previous_tunnel_setup: { total_ms: 12000 } });
    expect(manifest(first.out, 'r6').resumes?.[0]?.previous_tunnel_setup?.total_ms).toBe(12000);
  });

  it('resuming from report starts no tunnel, adds no resume entry and keeps the earlier tunnel_setup', async () => {
    const first = setup({ report: async () => Promise.reject(new Error('report bug')) });
    await expect(reproduce(first.d, { id: 'r9' })).rejects.toThrow();
    const again = setup({ up: async () => ({ setup_ms: 1, first_probe_ms: 1, total_ms: 2, generation: 9, at: 'z' }) });
    again.d.out = first.out;
    const m = await reproduce(again.d, { id: 'r9', from: 'report' });
    expect(again.ran).toEqual(['report 1-0', 'down']); // to = this fake log's seq now
    expect(m.tunnel_setup?.total_ms).toBe(12000);
    expect(m.resumes).toBeUndefined();
  });

  it('exits non-zero when a part of the report is FAIL (the stage itself is done, and runs/latest still moves: failures are published)', async () => {
    const { d, out } = setup({ report: async () => ({ note: 'PASS, PASS, FAIL, PASS', pass: false }) });
    const m = await reproduce(d, { id: 'r7' });
    expect(m.stages.report).toMatchObject({ status: 'done', pass: false, note: 'PASS, PASS, FAIL, PASS' });
    expect(exitCodeOf(m)).toBe(1);
    expect(readFileSync(join(out, 'latest'), 'utf8')).toBe('r7\n');
    expect(exitCodeOf(await reproduce(setup().d, { id: 'r8' }))).toBe(0);
  });

  it('refuses to resume a run that does not exist, and to start over a run that does', async () => {
    const { d } = setup();
    await expect(reproduce(d, { id: 'nope', from: 'agent' })).rejects.toThrow(/needs an existing run/);
    await reproduce(d, { id: 'r5' });
    await expect(reproduce(d, { id: 'r5' })).rejects.toThrow(/exists; resume it with --from/);
  });

  it('reads the highest seq from the flow log file', () => {
    const dir = mkdtempSync(join(tmpdir(), 'airlock-seq-'));
    const f = join(dir, 'flows.jsonl');
    writeFileSync(f, '{"seq":3}\n{"seq":12}\n{"seq":7}\n');
    expect(maxSeqOf(f)).toBe(12);
    expect(maxSeqOf(join(dir, 'none'))).toBe(0);
  });

  it('parses its arguments; --from needs --run', () => {
    expect(parseArgs(['reproduce'])).toEqual({ kind: 'reproduce', out: 'runs', samples: 3 });
    expect(parseArgs(['reproduce', '--from', 'measure', '--run', '20261221-120000'])).toEqual({
      kind: 'reproduce',
      out: 'runs',
      samples: 3,
      id: '20261221-120000',
      from: 'measure',
    });
    expect(() => parseArgs(['reproduce', '--from', 'measure'])).toThrow(/needs --run/);
    expect(() => parseArgs(['reproduce', '--from', 'swap', '--run', 'x'])).toThrow(/unknown stage swap/);
    expect(parseArgs(['measure', '--want', '5', '--cap', '15'])).toEqual({ kind: 'measure', out: 'runs', want: 5, cap: 15 });
    expect(() => parseArgs(['measure', '--want', '30', '--cap', '20'])).toThrow(/--cap must be at least --want/);
    expect(parseArgs(['report', '--run', 'r1'])).toEqual({ kind: 'report', out: 'runs', id: 'r1' });
  });
});
