// `airlock survey`: how long do tunnels keep carrying data, per Nym exit?
//
// exit runs with its watchdog's periodic probe off (AIRLOCK_PROBE_INTERVAL_MS
// = 0) so it never swaps a tunnel during a watch; the survey triggers every
// probe itself (`POST /probe`: TLS + one DoH query through the tunnel). For
// each build: `POST /tunnel/stop`, `POST /tunnel/start` (the Nym client
// picks the exit unless one is pinned), wait for `ready` or a failed
// attempt, then one exit-address check from the box and a probe every
// `everyS` seconds for `watchS` seconds. A failed build is a row too.

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { runBox } from './compose.js';
import { getState } from './control.js';
import type { StateView } from './control.js';
import type { Deps } from './commands.js';
import { down, up } from './commands.js';

export interface ProbeSample {
  /** Seconds after the tunnel went ready. */
  t_s: number;
  ok: boolean;
  ms: number | null;
}

export interface SurveyRow {
  build: number;
  started: string;
  outcome: 'ready' | 'probe_failed' | 'build_failed' | 'timeout';
  /** The IPR address the Nym client connected to (null if not reported). */
  ipr: string | null;
  /** The exit gateway's identity: the part of the IPR address after `@`. */
  gateway: string | null;
  generation: number | null;
  error: string | null;
  setup_ms: number | null;
  first_probe_ms: number | null;
  /** The address an echo service saw from the box (a Nym exit's). */
  exit_ip: string | null;
  watch_s: number;
  probes: ProbeSample[];
  probes_ok: number;
  probes_failed: number;
  /** First failed probe, seconds after ready; null if none failed. */
  first_failure_s: number | null;
  /** End of the first run of two failed probes in a row (what exit's watchdog acts on). */
  first_double_failure_s: number | null;
  /** The tunnel was replaced or lost during the watch. */
  replaced: boolean;
  /** Ready, and every probe in the watch succeeded. */
  survived: boolean;
}

export interface SurveyResult {
  mode: 'box';
  kind: 'tunnel-survival-survey';
  started: string;
  finished: string;
  builds: number;
  watch_s: number;
  every_s: number;
  ipr_pinned: string | null;
  probe: string;
  note: string;
  rows: SurveyRow[];
}

export interface SurveyOpts {
  builds: number;
  watchS: number;
  everyS: number;
  ipr?: string;
  out: string;
  keep: boolean;
  /** Limit for one build attempt to end (ready or failed). */
  attemptTimeoutMs?: number;
}

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

export function iso(ms: number): string {
  return new Date(ms).toISOString();
}

/** `YYYYMMDD-HHMMSS` (UTC) for run directories. */
export function runId(ms: number): string {
  return iso(ms).replace(/[-:]/g, '').replace('T', '-').slice(0, 15);
}

export function gatewayOf(ipr: string | null): string | null {
  if (!ipr) return null;
  const at = ipr.lastIndexOf('@');
  return at < 0 ? null : ipr.slice(at + 1);
}

/** Fills the derived fields of a row from its probe series. */
export function finishRow(r: SurveyRow): SurveyRow {
  r.probes_ok = r.probes.filter((p) => p.ok).length;
  r.probes_failed = r.probes.length - r.probes_ok;
  r.first_failure_s = r.probes.find((p) => !p.ok)?.t_s ?? null;
  r.first_double_failure_s = null;
  for (let i = 1; i < r.probes.length; i++) {
    const a = r.probes[i - 1];
    const b = r.probes[i];
    if (a && b && !a.ok && !b.ok) {
      r.first_double_failure_s = b.t_s;
      break;
    }
  }
  r.survived = r.outcome === 'ready' && !r.replaced && r.probes.length > 0 && r.probes_failed === 0;
  return r;
}

async function post(d: Deps, path: string): Promise<{ status: number; body: string }> {
  return d.control.request('POST', path);
}

/** Stops, starts, and waits for this attempt to end. */
async function attempt(d: Deps, build: number, timeoutMs: number): Promise<{ row: SurveyRow; ready?: StateView }> {
  const startedMs = d.now();
  await post(d, '/tunnel/stop');
  const st = await post(d, '/tunnel/start');
  let generation: number | null = null;
  try {
    generation = (JSON.parse(st.body) as StateView).generation;
  } catch {
    // keep null: the first /state below tells
  }
  const row: SurveyRow = {
    build,
    started: iso(startedMs),
    outcome: 'timeout',
    ipr: null,
    gateway: null,
    generation,
    error: null,
    setup_ms: null,
    first_probe_ms: null,
    exit_ip: null,
    watch_s: 0,
    probes: [],
    probes_ok: 0,
    probes_failed: 0,
    first_failure_s: null,
    first_double_failure_s: null,
    replaced: false,
    survived: false,
  };
  const deadline = startedMs + timeoutMs;
  while (d.now() < deadline) {
    await d.sleep(1000);
    const s = await getState(d.control);
    if (!s) continue;
    if (generation === null) generation = s.generation;
    const same = s.generation === generation;
    row.generation = s.generation;
    row.setup_ms = s.setup_ms;
    row.first_probe_ms = s.first_probe_ms;
    row.ipr = s.ipr_connected;
    row.gateway = gatewayOf(s.ipr_connected);
    if (s.state === 'ready' && same) {
      row.outcome = 'ready';
      return { row, ready: s };
    }
    if (s.state === 'failed' && (!same || s.error !== null)) {
      row.outcome = s.error === 'probe_failed' ? 'probe_failed' : 'build_failed';
      row.error = s.error;
      if (!same) row.generation = generation;
      return { row };
    }
  }
  row.error = 'no outcome within the attempt limit';
  return { row };
}

/** The address an echo service sees from the box, or null. */
async function exitIp(d: Deps): Promise<string | null> {
  const r = await d.runner.run(
    runBox(d.root, ['curl', '-s', '-m', '30', 'https://api.ipify.org'], false),
    'pipe',
  );
  const ip = r.stdout.trim();
  return r.code === 0 && IPV4.test(ip) ? ip : null;
}

/** Probes every `everyS` for `watchS` seconds after `readyMs`. */
async function watch(d: Deps, row: SurveyRow, readyMs: number, watchS: number, everyS: number): Promise<void> {
  for (let k = 1; k * everyS <= watchS; k++) {
    const at = readyMs + k * everyS * 1000;
    const wait = at - d.now();
    if (wait > 0) await d.sleep(wait);
    const t_s = Math.round((d.now() - readyMs) / 1000);
    let sample: ProbeSample = { t_s, ok: false, ms: null };
    try {
      const r = await post(d, '/probe');
      if (r.status === 200) {
        const p = JSON.parse(r.body) as { ok: boolean; ms: number; generation: number };
        sample = { t_s, ok: p.ok, ms: p.ms };
        if (p.generation !== row.generation) row.replaced = true;
      } else {
        // 409: no tunnel is ready any more.
        row.replaced = true;
      }
    } catch {
      // unreachable control endpoint: counted as a failed probe
    }
    row.probes.push(sample);
    row.watch_s = t_s;
    if (row.replaced) break;
  }
}

export function markdown(res: SurveyResult): string {
  const short = (g: string | null) => (g ? `${g.slice(0, 8)}…` : 'not reported');
  const lines = [
    `# Tunnel survival survey`,
    '',
    `${res.rows.length} builds, ${res.started} to ${res.finished}. Each ready tunnel was probed every ${res.every_s} s for ${res.watch_s} s (${res.probe}). Exit ${res.ipr_pinned ? `pinned: ${res.ipr_pinned}` : 'chosen by the Nym client (not pinned)'}.`,
    '',
    '| # | exit gateway | outcome | setup ms | first probe ms | exit IP | probes ok | first failure (s) | 2 failures in a row (s) |',
    '|---|---|---|---|---|---|---|---|---|',
  ];
  for (const r of res.rows) {
    const probes = r.outcome === 'ready' ? `${r.probes_ok}/${r.probes.length}` : '-';
    const ff = r.outcome !== 'ready' ? '-' : (r.first_failure_s ?? 'none');
    const df = r.outcome !== 'ready' ? '-' : (r.first_double_failure_s ?? 'none');
    lines.push(
      `| ${r.build} | ${short(r.gateway)} | ${r.outcome}${r.replaced ? ' (lost)' : ''} | ${r.setup_ms ?? '-'} | ${r.first_probe_ms ?? '-'} | ${r.exit_ip ?? '-'} | ${probes} | ${ff} | ${df} |`,
    );
  }
  const ready = res.rows.filter((r) => r.outcome === 'ready');
  const survived = res.rows.filter((r) => r.survived);
  const noDouble = ready.filter((r) => r.first_double_failure_s === null && !r.replaced);
  lines.push(
    '',
    `Ready: ${ready.length}/${res.rows.length}. Every probe passed for ${res.watch_s} s: ${survived.length}. No two failures in a row (the watchdog would have kept it): ${noDouble.length}.`,
    '',
    res.note,
    '',
  );
  return lines.join('\n');
}

export async function survey(d: Deps, o: SurveyOpts): Promise<{ dir: string; result: SurveyResult }> {
  const startedMs = d.now();
  d.err(`survey: ${o.builds} builds, probe every ${o.everyS} s for ${o.watchS} s each${o.ipr ? `, pinned to ${o.ipr}` : ''}`);
  // The watchdog's periodic probe is off: the survey probes, and no tunnel is
  // swapped during a watch.
  await up(
    d,
    { build: false, recreate: true, extraEnv: { AIRLOCK_PROBE_INTERVAL_MS: '0' }, ...(o.ipr ? { ipr: o.ipr } : {}) },
    d.err,
  );
  const rows: SurveyRow[] = [];
  for (let b = 1; b <= o.builds; b++) {
    const { row, ready } = await attempt(d, b, o.attemptTimeoutMs ?? 150_000);
    if (ready) {
      const readyMs = d.now();
      const ip = exitIp(d);
      await watch(d, row, readyMs, o.watchS, o.everyS);
      row.exit_ip = await ip;
    }
    finishRow(row);
    rows.push(row);
    d.err(
      `survey: build ${b}: ${row.outcome}${row.error ? ` (${row.error})` : ''}, gateway ${row.gateway ?? '?'}` +
        (row.outcome === 'ready'
          ? `, setup ${row.setup_ms} + ${row.first_probe_ms} ms, probes ${row.probes_ok}/${row.probes.length}, first failure ${row.first_failure_s ?? 'none'}`
          : ''),
    );
  }
  const result: SurveyResult = {
    mode: 'box',
    kind: 'tunnel-survival-survey',
    started: iso(startedMs),
    finished: iso(d.now()),
    builds: o.builds,
    watch_s: o.watchS,
    every_s: o.everyS,
    ipr_pinned: o.ipr ?? null,
    probe: 'POST /probe: fresh tunnel connection, TLS, one DoH A query for example.com; ok = NOERROR answer',
    note:
      'The exit gateway is read from the Nym SDK\'s "Connecting to IP packet router at <address>" log line (nym-smolmix 4.0.0 exposes no API for it); the exit IP is what api.ipify.org saw from the box. A probe opens a new connection through the mixnet each time, so a single failure can be a lost connect rather than a dead tunnel; "2 failures in a row" is what exit\'s watchdog acts on.',
    rows,
  };
  const dir = join(o.out, `survey-${runId(startedMs)}`);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'survey.json'), `${JSON.stringify(result, null, 2)}\n`);
  writeFileSync(join(dir, 'survey.md'), markdown(result));
  if (!o.keep) await down(d);
  return { dir, result };
}
