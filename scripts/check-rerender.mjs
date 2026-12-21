#!/usr/bin/env node
// Re-decides and re-renders committed runs from their committed files only,
// in a scratch copy, and fails on any difference other than the fields
// documented as changing when a run is re-decided:
//   - the code that decided or rendered it (`code_commit`, `code_dirty`,
//     "code `…`", "decided by commit …", "(with uncommitted changes)"),
//   - when it was done (`decided_at`, `generated_at`, `redecided_at`, and
//     those same instants where a note quotes them),
//   - `reassembled` (true after any re-decision),
//   - for a run never re-decided before (escape.json `reassembled: false`,
//     agent.json without `reassembled`), what a first re-decision adds and
//     nothing else: escape.md's "re-assembled <time> from
//     observations.json"; agent.json's `redecided_at`, the re-match sentence
//     of its `note` and `first_decision`, once `first_decision` is checked
//     to say the committed result; and the report's Limits clause about the
//     re-match with its `first_decision` (same check).
// Everything else (verdicts, counts, every table row, every Limits clause)
// must come out byte for byte the same. A file that only the re-made copy
// has is a difference too.
//
// What it knows how to re-make, per run directory:
//   - observations.json            → airlock escape --redecide
//   - agent.json + flows.jsonl     → airlock agent --redecide
//   - routing-report.json          → airlock report --run (a generated report;
//                                     a hand-written routing-report.md alone is not),
//                                     unless the report is anchored (below)
//   - identities.json, format 2    → identities.md re-rendered, and each box
//                                     run's outer verdict re-derived from its
//                                     stored destinations and capture status
// A directory with none of these is listed as skipped, with the reason.
//
// An anchored report is not re-rendered: when agent.json's evidence step
// recorded the report's SHA-256 (`detail.sha256`) and an anchor transaction
// on chain 97, routing-report.md is the file whose hash is on chain, and it
// must stay byte for byte as it was. The check is then that its SHA-256 is
// the anchored one (routing-report.json is compared as committed). A
// re-render of such a run need not come out the same: agent.json can change
// after the report (the evidence re-run is merged into it), and in run
// 20261221-195149 that merge replaced three resolver addresses with the
// placeholder before the merge was fixed (its CORRECTIONS.md).
//
//   node scripts/check-rerender.mjs [run id ...]   (default: every directory under runs/)
//
// Needs the packages built (pnpm build). Exit code 0: identical; 1: a
// difference (printed); 2: a re-decision itself failed.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const cli = join(root, 'packages', 'cli', 'dist', 'index.js');
const report = await import(pathToFileURL(join(root, 'packages', 'report', 'dist', 'index.js')).href);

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
  if (v && typeof v === 'object')
    return Object.fromEntries(
      Object.entries(v)
        .filter(([k]) => !DROP_KEYS.includes(k))
        .map(([k, x]) => [k, stripKeys(x)]),
    );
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

function filesOf(dir) {
  return readdirSync(dir)
    .filter((f) => statSync(join(dir, f)).isFile())
    .sort();
}

const readJ = (p) => JSON.parse(readFileSync(p, 'utf8'));

/**
 * A run re-decided here for the first time: removes from the re-made copy
 * what any first re-decision adds (see the header), after checking that the
 * recorded first decision is the committed one. A mismatch is left in place,
 * so it shows as a difference.
 */
function firstRedecision(committed, copy, id) {
  const has = (f) => existsSync(join(committed, f)) && existsSync(join(copy, f));
  if (has('escape.json') && has('escape.md') && readJ(join(committed, 'escape.json')).reassembled === false) {
    const p = join(copy, 'escape.md');
    writeFileSync(p, readFileSync(p, 'utf8').replace(/, re-assembled [0-9T:.-]+Z from observations\.json/, ''));
  }
  if (!has('agent.json')) return;
  const ca = readJ(join(committed, 'agent.json'));
  if ('reassembled' in ca) return;
  const ap = join(copy, 'agent.json');
  const ra = readJ(ap);
  const fd = ra.first_decision;
  if (!fd || fd.recorded_result !== ca.result || fd.result !== ca.result) {
    console.log(
      `DIFFERENT: runs/${id}/agent.json: first_decision ${JSON.stringify(fd && { result: fd.result, recorded_result: fd.recorded_result })} does not say the committed result ${ca.result}`,
    );
    return;
  }
  delete ra.first_decision;
  delete ra.redecided_at;
  ra.reassembled = ca.reassembled;
  if (typeof ra.note === 'string') ra.note = ra.note.replace(/ Re-matched on [0-9T:.-]+Z from this run's flows\.jsonl \(reassembled\):.*$/, '');
  writeFileSync(ap, JSON.stringify(ra, null, 2));
  const clause = (l) => l.startsWith("agent.json was re-matched from this run's flows.jsonl") || l.startsWith('the match made on the day said');
  if (has('routing-report.json')) {
    const cr = readJ(join(committed, 'routing-report.json'));
    const rp = join(copy, 'routing-report.json');
    const rr = readJ(rp);
    if (Array.isArray(rr.limits) && !(cr.limits ?? []).some(clause)) rr.limits = rr.limits.filter((l) => !clause(l));
    const strip = (v, c) => {
      if (Array.isArray(v)) return v.map((x, i) => strip(x, c?.[i]));
      if (v && typeof v === 'object') {
        const o = {};
        for (const [k, x] of Object.entries(v)) o[k] = k === 'first_decision' && c && c[k] === null && x && x.result === ca.result ? null : strip(x, c?.[k]);
        return o;
      }
      return v;
    };
    writeFileSync(rp, JSON.stringify(strip(rr, cr), null, 2));
  }
  if (has('routing-report.md')) {
    const mp = join(copy, 'routing-report.md');
    const lines = readFileSync(mp, 'utf8')
      .split('\n')
      .map((l) =>
        l.startsWith('Limits: ')
          ? `Limits: ${l
              .slice(8)
              .split('; ')
              .filter((c) => !clause(c))
              .join('; ')}`
          : l,
      );
    writeFileSync(mp, lines.join('\n'));
  }
}

/** The report SHA-256 the evidence step anchored on chain 97, or null. */
function anchoredHash(dir) {
  if (!existsSync(join(dir, 'agent.json'))) return null;
  const ev = (readJ(join(dir, 'agent.json')).steps ?? []).find((s) => s.step === 'evidence');
  const d = ev?.detail ?? {};
  const tx = d.anchors?.['97']?.tx ?? null;
  return typeof d.sha256 === 'string' && typeof tx === 'string' ? d.sha256 : null;
}

/** What can be re-made in `dir` (a run directory), or the reason nothing can. */
function plan(dir) {
  const has = (f) => existsSync(join(dir, f));
  const steps = [];
  if (has('observations.json')) steps.push('escape');
  if (has('agent.json') && has('flows.jsonl')) steps.push('agent');
  if (has('routing-report.json')) steps.push(anchoredHash(dir) && has('routing-report.md') ? 'anchored' : 'report');
  let idSkip = null;
  if (has('identities.json')) {
    const f = JSON.parse(readFileSync(join(dir, 'identities.json'), 'utf8'));
    if (f.format === 'airlock-identities/2') steps.push('identities');
    else idSkip = `identities.json is ${f.format}: its outer check is a recorded verdict only (no destination list), not re-derivable`;
  }
  return { steps, idSkip };
}

/** Re-makes `id` in a scratch copy and compares; returns the number of differences, or -1 if a re-decision failed. */
function check(id, steps) {
  const committed = join(root, 'runs', id);
  const scratch = mkdtempSync(join(tmpdir(), 'airlock-rerender-'));
  const copy = join(scratch, 'runs', id);
  cpSync(committed, copy, { recursive: true });
  const argsOf = { escape: ['escape', '--redecide', id], agent: ['agent', '--redecide', id], report: ['report', '--run', id] };
  for (const step of steps) {
    if (step === 'anchored') {
      const want = anchoredHash(committed);
      const got = `0x${createHash('sha256')
        .update(readFileSync(join(committed, 'routing-report.md')))
        .digest('hex')}`;
      if (got !== want) {
        console.log(`DIFFERENT: runs/${id}/routing-report.md: SHA-256 ${got}, but the evidence step anchored ${want}`);
        rmSync(scratch, { recursive: true, force: true });
        return 1;
      }
      console.error(`check-rerender: ${id}: routing-report.md is the anchored file (SHA-256 ${got}); not re-rendered`);
      continue;
    }
    if (step === 'identities') {
      const f = JSON.parse(readFileSync(join(copy, 'identities.json'), 'utf8'));
      writeFileSync(join(copy, 'identities.md'), report.identitiesMarkdown(f));
      for (const r of f.runs) {
        const derived = report.outerVerdict(r.outer);
        if (derived !== r.outer.result) {
          console.log(
            `DIFFERENT: runs/${id}/identities.json: run ${r.label}: outer result ${r.outer.result} recorded, ${derived} re-derived from its destinations and capture status`,
          );
          rmSync(scratch, { recursive: true, force: true });
          return 1;
        }
      }
      if (f.builds_outer && report.outerVerdict(f.builds_outer) !== f.builds_outer.result) {
        console.log(`DIFFERENT: runs/${id}/identities.json: builds_outer result ${f.builds_outer.result} recorded, re-derived differently`);
        rmSync(scratch, { recursive: true, force: true });
        return 1;
      }
      console.error(`check-rerender: ${id}: identities.md re-rendered, outer verdicts re-derived`);
      continue;
    }
    const args = argsOf[step];
    const r = spawnSync(process.execPath, [cli, ...args], { env: { ...process.env, AIRLOCK_ROOT: scratch }, encoding: 'utf8' });
    console.error(`check-rerender: airlock ${args.join(' ')}: exit ${r.status}`);
    // escape/agent/report exit 1 on a FAIL verdict: that is a result to compare, not an error.
    if (r.status !== 0 && r.status !== 1) {
      console.error(r.stderr);
      rmSync(scratch, { recursive: true, force: true });
      return -1;
    }
  }
  firstRedecision(committed, copy, id);
  const before = markers(committed);
  const after = markers(copy);
  let differences = 0;
  const names = [...new Set([...filesOf(committed), ...filesOf(copy)])].sort();
  for (const f of names) {
    if (!existsSync(join(committed, f))) {
      differences++;
      console.log(`DIFFERENT: runs/${id}/${f} exists only in the re-made copy`);
      continue;
    }
    const a = readFileSync(join(committed, f), 'utf8');
    const b = existsSync(join(copy, f)) ? readFileSync(join(copy, f), 'utf8') : '';
    let na;
    let nb;
    if (f.endsWith('.json') && b !== '') {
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
    console.log(
      `DIFFERENT: runs/${id}/${f}, first at line ${at + 1}:\n  committed: ${(la[at] ?? '').slice(0, 400)}\n  re-made:   ${(lb[at] ?? '').slice(0, 400)}`,
    );
  }
  rmSync(scratch, { recursive: true, force: true });
  return differences;
}

const runsDir = join(root, 'runs');
const ids =
  process.argv.length > 2
    ? process.argv.slice(2)
    : readdirSync(runsDir)
        .filter((d) => statSync(join(runsDir, d)).isDirectory())
        .sort();
let failed = 0;
let broken = 0;
for (const id of ids) {
  if (!existsSync(join(runsDir, id))) {
    console.error(`check-rerender: no run runs/${id}`);
    process.exit(2);
  }
  const { steps, idSkip } = plan(join(runsDir, id));
  if (idSkip) console.log(`check-rerender: runs/${id}: identities skipped: ${idSkip}`);
  if (steps.length === 0) {
    if (!idSkip)
      console.log(
        `check-rerender: runs/${id}: skipped: no file this script knows how to re-make (${filesOf(join(runsDir, id)).join(', ') || 'only subdirectories'})`,
      );
    continue;
  }
  const d = check(id, steps);
  if (d < 0) broken++;
  else if (d > 0) {
    failed++;
    console.log(`check-rerender: ${d} file(s) of runs/${id} differ after re-deciding from the committed files`);
  } else
    console.log(
      `check-rerender: runs/${id}: ${steps.map((x) => (x === 'anchored' ? 'report (anchored: its SHA-256 checked, not re-rendered)' : x)).join(', ')} re-made from the committed files; no difference beyond commit, timestamps and reassembled`,
    );
}
if (broken) process.exit(2);
if (failed) process.exit(1);
