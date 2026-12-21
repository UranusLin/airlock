#!/usr/bin/env node
// Re-decides and re-renders a committed run from its committed files only,
// in a scratch copy, and fails on any difference other than the fields
// documented as changing when a run is re-decided:
//   - the code that decided or rendered it (`code_commit`, `code_dirty`,
//     "code `…`", "decided by commit …", "(with uncommitted changes)"),
//   - when it was done (`decided_at`, `generated_at`, `redecided_at`, and
//     those same instants where a note quotes them),
//   - `reassembled` (true after any re-decision).
// Everything else (verdicts, counts, every table row, every Limits clause)
// must come out byte for byte the same.
//
//   node scripts/check-rerender.mjs [run id]      (default: runs/latest)
//
// Needs the CLI built (pnpm build). Exit code 0: identical; 1: a difference
// (printed); 2: the re-decision itself failed.

import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const id = process.argv[2] ?? readFileSync(join(root, 'runs', 'latest'), 'utf8').trim();
const committed = join(root, 'runs', id);
if (!existsSync(committed)) {
  console.error(`check-rerender: no run ${committed}`);
  process.exit(2);
}
const scratch = mkdtempSync(join(tmpdir(), 'airlock-rerender-'));
const copy = join(scratch, 'runs', id);
cpSync(committed, copy, { recursive: true });
const cli = join(root, 'packages', 'cli', 'dist', 'index.js');

const steps = [];
if (existsSync(join(copy, 'observations.json'))) steps.push(['escape', '--redecide', id]);
if (existsSync(join(copy, 'agent.json')) && existsSync(join(copy, 'flows.jsonl'))) steps.push(['agent', '--redecide', id]);
if (existsSync(join(copy, 'routing-report.md'))) steps.push(['report', '--run', id]);
for (const args of steps) {
  const r = spawnSync(process.execPath, [cli, ...args], { env: { ...process.env, AIRLOCK_ROOT: scratch }, encoding: 'utf8' });
  console.error(`check-rerender: airlock ${args.join(' ')}: exit ${r.status}`);
  // escape/agent/report exit 1 on a FAIL verdict: that is a result to compare, not an error.
  if (r.status !== 0 && r.status !== 1) {
    console.error(r.stderr);
    rmSync(scratch, { recursive: true, force: true });
    process.exit(2);
  }
}

const TIME_KEYS = ['decided_at', 'generated_at', 'redecided_at'];
const DROP_KEYS = ['code_commit', 'code_dirty', 'reassembled', ...TIME_KEYS];

/** Every value of the given keys anywhere in a JSON value. */
function valuesOf(v, keys, out = new Set()) {
  if (Array.isArray(v)) for (const x of v) valuesOf(x, keys, out);
  else if (v && typeof v === 'object') {
    for (const [k, x] of Object.entries(v)) {
      if (keys.includes(k) && typeof x === 'string') out.add(x);
      valuesOf(x, keys, out);
    }
  }
  return out;
}

function stripKeys(v) {
  if (Array.isArray(v)) return v.map(stripKeys);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).filter(([k]) => !DROP_KEYS.includes(k)).map(([k, x]) => [k, stripKeys(x)]));
  return v;
}

/** The instants and commits a directory's files name in those fields. */
function markers(dir) {
  const times = new Set();
  const commits = new Set();
  for (const f of readdirSync(dir).filter((f) => f.endsWith('.json'))) {
    const v = JSON.parse(readFileSync(join(dir, f), 'utf8'));
    for (const t of valuesOf(v, TIME_KEYS)) times.add(t);
    for (const c of valuesOf(v, ['code_commit'])) commits.add(c);
  }
  return { times, commits };
}

function normalizeText(text, m) {
  let t = text;
  for (const x of m.times) t = t.split(x).join('<time>');
  for (const c of m.commits) {
    t = t.split(c).join('<commit>');
    if (c.length >= 12) t = t.split(c.slice(0, 12)).join('<commit>');
  }
  return t.split(' (with uncommitted changes)').join('');
}

const before = markers(committed);
const after = markers(copy);
let differences = 0;
for (const f of readdirSync(committed).sort()) {
  const a = readFileSync(join(committed, f), 'utf8');
  const b = readFileSync(join(copy, f), 'utf8');
  let na;
  let nb;
  if (f.endsWith('.json')) {
    na = normalizeText(JSON.stringify(stripKeys(JSON.parse(a)), null, 2), before);
    nb = normalizeText(JSON.stringify(stripKeys(JSON.parse(b)), null, 2), after);
  } else {
    na = normalizeText(a, before);
    nb = normalizeText(b, after);
  }
  if (na === nb) continue;
  differences++;
  const la = na.split('\n');
  const lb = nb.split('\n');
  const at = la.findIndex((l, i) => l !== lb[i]);
  console.log(`DIFFERENT: runs/${id}/${f}, first at line ${at + 1}:\n  committed: ${(la[at] ?? '').slice(0, 400)}\n  re-made:   ${(lb[at] ?? '').slice(0, 400)}`);
}
rmSync(scratch, { recursive: true, force: true });
if (differences) {
  console.log(`check-rerender: ${differences} file(s) of runs/${id} differ after re-deciding from the committed files`);
  process.exit(1);
}
console.log(`check-rerender: runs/${id}: ${steps.map((s) => s[0]).join(', ')} re-made from the committed files; no difference beyond commit, timestamps and reassembled`);
