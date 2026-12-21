// `airlock survey`: how long do tunnels keep carrying data, per Nym exit?
//
// exit runs with its watchdog's periodic probe off (AIRLOCK_PROBE_INTERVAL_MS
// = 0) so it never swaps a tunnel during a watch; the survey triggers every
// probe itself (`POST /probe`: TLS + one DoH query through the tunnel). For
// each build: `POST /tunnel/stop`, `POST /tunnel/start` (the Nym client
// picks the exit unless one is pinned), wait for `ready` or a failed
// attempt, then one exit-address check from the box and, every `everyS`
// seconds for `watchS` seconds, a probe (its failure stage recorded: tcp,
// tls, h2, dns, or a timeout at one of them) and, separately, a neutral
// request from the box: an `eth_chainId` POST to a BNB testnet RPC, once by
// name (through the box's resolver, so DoH) and once by address (`curl
// --resolve` with an address looked up on the host at the start, so no DoH).
// A tunnel whose by-address request works while DoH fails is alive. A failed
// build is a row too, with its readiness probe's error.
//
// The files are rewritten after every build (`complete: false` until the
// end). On every way out (normal end, --keep, SIGINT/SIGTERM, a crash) the
// exit is either torn down (one this survey started) or recreated with the
// normal probe interval (--keep, or an exit that was already running, which
// the survey says before it recreates it).

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { runBox } from './compose.js';
import { getState } from './control.js';
import type { StateView } from './control.js';
import type { Deps } from './commands.js';
import { down, Interrupted, isExitRunning, startExit, up, where } from './commands.js';

export interface ProbeSample {
  /** Seconds after the tunnel went ready. */
  t_s: number;
  ok: boolean;
  ms: number | null;
  /** The failed stage and what happened (exit's wording); null if ok. */
  error: string | null;
}

/** The neutral request (`eth_chainId` by name, from the box). */
export interface NeutralSample {
  t_s: number;
  /** HTTP 200 with a JSON-RPC result. */
  ok: boolean;
  /** Where it stopped: `dns`, `tcp`, `tls`, `http`, or `ok`. */
  stage: 'dns' | 'tcp' | 'tls' | 'http' | 'ok';
  curl_exit: number;
  http: number;
  total_ms: number;
}

export const NEUTRAL_URL = 'https://bsc-testnet-rpc.publicnode.com';
const NEUTRAL_BODY = '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}';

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
  /** The neutral request by name (needs the box resolver, so DoH). */
  neutral: NeutralSample[];
  neutral_ok: number;
  /** The same request to a fixed address (`--resolve`): no DoH involved. */
  neutral_by_ip: NeutralSample[];
  neutral_by_ip_ok: number;
  /** Failed probes by stage (`tcp`, `tls`, `h2`, `dns`, `timeout at <stage>`). */
  probe_failures_by_stage: Record<string, number>;
  /** Intervals where the probe failed but the by-address neutral request worked (tunnel alive, DoH not). */
  doh_failed_neutral_ok: number;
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
  /** False while it runs, and if it was stopped early. */
  complete: boolean;
  /** Why it ended early (an interrupt, an error); null when complete. */
  stopped: string | null;
  started: string;
  finished: string;
  builds: number;
  watch_s: number;
  every_s: number;
  ipr_pinned: string | null;
  /** The address the by-address neutral request used (looked up on the host). */
  neutral_ip: string | null;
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

/** The stage of a probe error: `tcp`, `tls`, `h2`, `dns` or `timeout at <stage>`. */
export function stageOf(error: string | null): string | null {
  if (!error) return null;
  const first = error.split('; ')[0] ?? error;
  const t = /^timeout at (\w+)/.exec(first);
  if (t) return `timeout at ${t[1]}`;
  return first.split(/[ :]/)[0] ?? null;
}

/** Reads the neutral request from curl's exit code and its `-w` line. */
export function neutralResult(t_s: number, code: number, stdout: string): NeutralSample {
  const nl = stdout.lastIndexOf('\n');
  const body = stdout.slice(0, Math.max(nl, 0));
  const [http = 0, dns = 0, connect = 0, tls = 0, total = 0] = stdout
    .slice(nl + 1)
    .trim()
    .split(/\s+/)
    .map(Number);
  const ok = code === 0 && http === 200 && /"result"\s*:/.test(body);
  let stage: NeutralSample['stage'];
  if (ok) stage = 'ok';
  else if (code === 6 || dns === 0) stage = 'dns';
  else if (code === 7 || connect === 0) stage = 'tcp';
  else if (code === 35 || tls === 0) stage = 'tls';
  else stage = 'http';
  return { t_s, ok, stage, curl_exit: code, http, total_ms: Math.round(total * 1000) };
}

/** Fills the derived fields of a row from its probe series. */
export function finishRow(r: SurveyRow): SurveyRow {
  r.probes_ok = r.probes.filter((p) => p.ok).length;
  r.neutral_ok = r.neutral.filter((n) => n.ok).length;
  r.neutral_by_ip_ok = r.neutral_by_ip.filter((n) => n.ok).length;
  r.probe_failures_by_stage = {};
  for (const p of r.probes) {
    const st = p.ok ? null : (stageOf(p.error) ?? 'unknown');
    if (st) r.probe_failures_by_stage[st] = (r.probe_failures_by_stage[st] ?? 0) + 1;
  }
  r.doh_failed_neutral_ok = r.probes.filter((p) => !p.ok && r.neutral_by_ip.some((n) => n.t_s === p.t_s && n.ok)).length;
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
async function attempt(d: Deps, build: number, timeoutMs: number, nap: (ms: number) => Promise<void>): Promise<{ row: SurveyRow; ready?: StateView }> {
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
    neutral: [],
    neutral_ok: 0,
    neutral_by_ip: [],
    neutral_by_ip_ok: 0,
    probe_failures_by_stage: {},
    doh_failed_neutral_ok: 0,
    first_failure_s: null,
    first_double_failure_s: null,
    replaced: false,
    survived: false,
  };
  const deadline = startedMs + timeoutMs;
  while (d.now() < deadline) {
    await nap(1000);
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
      row.error = s.error === 'probe_failed' && s.last_probe_error ? `${s.error}: ${s.last_probe_error}` : s.error;
      if (!same) row.generation = generation;
      return { row };
    }
  }
  row.error = 'no outcome within the attempt limit';
  return { row };
}

/** The address an echo service sees from the box, or null. */
async function exitIp(d: Deps): Promise<string | null> {
  const r = await d.runner.run(runBox(where(d), ['curl', '-s', '-m', '30', 'https://api.ipify.org'], false), 'pipe');
  const ip = r.stdout.trim();
  return r.code === 0 && IPV4.test(ip) ? ip : null;
}

/** The neutral request from the box: `eth_chainId` by name, or to `ip`. */
async function neutral(d: Deps, t_s: number, ip: string | null = null): Promise<NeutralSample> {
  const host = new URL(NEUTRAL_URL).hostname;
  const r = await d.runner.run(
    runBox(
      where(d),
      [
        'curl',
        '-sS',
        '-m',
        '15',
        ...(ip ? ['--resolve', `${host}:443:${ip}`] : []),
        '-X',
        'POST',
        '-H',
        'content-type: application/json',
        '--data',
        NEUTRAL_BODY,
        '-w',
        '\\n%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_total}',
        NEUTRAL_URL,
      ],
      false,
    ),
    'pipe',
  );
  return neutralResult(t_s, r.code, r.stdout);
}

/** Probes every `everyS` for `watchS` seconds after `readyMs`. */
async function watch(
  d: Deps,
  row: SurveyRow,
  readyMs: number,
  watchS: number,
  everyS: number,
  neutralIp: string | null,
  nap: (ms: number) => Promise<void>,
): Promise<void> {
  for (let k = 1; k * everyS <= watchS; k++) {
    const at = readyMs + k * everyS * 1000;
    const wait = at - d.now();
    if (wait > 0) await nap(wait);
    const t_s = Math.round((d.now() - readyMs) / 1000);
    const control = neutral(d, t_s);
    const controlIp = neutralIp ? neutral(d, t_s, neutralIp) : null;
    let sample: ProbeSample = { t_s, ok: false, ms: null, error: 'control endpoint did not answer' };
    try {
      const r = await post(d, '/probe');
      if (r.status === 200) {
        const p = JSON.parse(r.body) as { ok: boolean; ms: number; generation: number; error?: string | null };
        sample = { t_s, ok: p.ok, ms: p.ms, error: p.ok ? null : (p.error ?? 'failed') };
        if (p.generation !== row.generation) row.replaced = true;
      } else {
        // 409: no tunnel is ready any more.
        sample.error = 'no tunnel ready';
        row.replaced = true;
      }
    } catch {
      // unreachable control endpoint: counted as a failed probe
    }
    row.probes.push(sample);
    row.neutral.push(await control);
    if (controlIp) row.neutral_by_ip.push(await controlIp);
    row.watch_s = t_s;
    if (row.replaced) break;
  }
}

export function markdown(res: SurveyResult): string {
  const short = (g: string | null) => (g ? `${g.slice(0, 8)}…` : 'not reported');
  const lines = [
    `# Tunnel survival survey`,
    '',
    ...(res.complete ? [] : [`**incomplete**: ${res.stopped ?? 'still running'}; ${res.rows.length} of ${res.builds} builds recorded.`, '']),
    `${res.rows.length} builds, ${res.started} to ${res.finished}. Each ready tunnel was probed every ${res.every_s} s for ${res.watch_s} s (${res.probe}). Exit ${res.ipr_pinned ? `pinned: ${res.ipr_pinned}` : 'chosen by the Nym client (not pinned)'}.`,
    '',
    '| # | exit gateway | outcome | setup ms | first probe ms | exit IP | probes ok | neutral by name ok | neutral by address ok | first failure (s) | 2 failures in a row (s) | probe failures by stage |',
    '|---|---|---|---|---|---|---|---|---|---|---|---|',
  ];
  for (const r of res.rows) {
    const ready = r.outcome === 'ready';
    const probes = ready ? `${r.probes_ok}/${r.probes.length}` : '-';
    const neutralOk = r.neutral.length > 0 ? `${r.neutral_ok}/${r.neutral.length}` : '-';
    const neutralIpOk = r.neutral_by_ip.length > 0 ? `${r.neutral_by_ip_ok}/${r.neutral_by_ip.length}` : '-';
    const ff = !ready ? '-' : (r.first_failure_s ?? 'none');
    const df = !ready ? '-' : (r.first_double_failure_s ?? 'none');
    const stages = ready
      ? Object.entries(r.probe_failures_by_stage)
          .map(([k, v]) => `${k} ${v}`)
          .join(', ') || '-'
      : `readiness: ${stageOf(r.error?.replace(/^probe_failed: /, '') ?? null) ?? r.error ?? '-'}`;
    lines.push(
      `| ${r.build} | ${short(r.gateway)} | ${r.outcome}${r.replaced ? ' (lost)' : ''} | ${r.setup_ms ?? '-'} | ${r.first_probe_ms ?? '-'} | ${r.exit_ip ?? '-'} | ${probes} | ${neutralOk} | ${neutralIpOk} | ${ff} | ${df} | ${stages} |`,
    );
  }
  const ready = res.rows.filter((r) => r.outcome === 'ready');
  const survived = res.rows.filter((r) => r.survived);
  const noDouble = ready.filter((r) => r.first_double_failure_s === null && !r.replaced);
  const aliveDohFailed = ready.reduce((n, r) => n + r.doh_failed_neutral_ok, 0);
  lines.push(
    '',
    `Intervals where the DoH probe failed but the neutral request to a fixed address (${NEUTRAL_URL} at ${res.neutral_ip ?? 'n/a'}, eth_chainId, no DoH) worked: ${aliveDohFailed}.`,
    '',
    `Ready: ${ready.length}/${res.rows.length}. Every probe passed for ${res.watch_s} s: ${survived.length}. No two failures in a row (the watchdog would have kept it): ${noDouble.length}.`,
    '',
    res.note,
    '',
  );
  return lines.join('\n');
}

const PROBE_TEXT =
  'POST /probe: one DoH A query for example.com on the connection the readiness probe opened (one cold reconnect, across both upstreams, before it counts as failed); ok = NOERROR; limit 20 s, 10 s on the open connection (readiness 20 s); neutral: box curl POST eth_chainId to https://bsc-testnet-rpc.publicnode.com, by name (box resolver, DoH) and by a fixed address (--resolve, no DoH), 15 s each';
const NOTE_TEXT =
  'The exit gateway is read from the Nym SDK\'s "Connecting to IP packet router at <address>" log line (nym-smolmix 4.0.0 exposes no API for it); the exit IP is what api.ipify.org saw from the box. A probe reuses the connection the readiness probe opened and reconnects once before it fails; the neutral requests open a new connection (tunnel connect, TLS) every time, so they also measure how often fresh connects through the mixnet complete. "2 failures in a row" is what exit\'s watchdog acts on.';

export async function survey(d: Deps, o: SurveyOpts): Promise<{ dir: string; result: SurveyResult }> {
  const startedMs = d.now();
  d.err(`survey: ${o.builds} builds, probe every ${o.everyS} s for ${o.watchS} s each${o.ipr ? `, pinned to ${o.ipr}` : ''}`);
  const dir = join(o.out, `survey-${runId(startedMs)}`);
  const rows: SurveyRow[] = [];
  let neutralIp: string | null = null;
  const result = (complete: boolean, stopped: string | null): SurveyResult => ({
    mode: 'box',
    kind: 'tunnel-survival-survey',
    complete,
    stopped,
    started: iso(startedMs),
    finished: iso(d.now()),
    builds: o.builds,
    watch_s: o.watchS,
    every_s: o.everyS,
    ipr_pinned: o.ipr ?? null,
    neutral_ip: neutralIp,
    probe: PROBE_TEXT,
    note: NOTE_TEXT,
    rows,
  });
  const save = (r: SurveyResult): void => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'survey.json'), `${JSON.stringify(r, null, 2)}\n`);
    writeFileSync(join(dir, 'survey.md'), markdown(r));
  };

  // A signal stops the survey at its next wait; cleanup runs below.
  let interrupted: NodeJS.Signals | null = null;
  let wake: (() => void) | null = null;
  const unhook = d.onInterrupt((sig) => {
    interrupted ??= sig;
    d.err(`survey: ${sig}: stopping after cleanup`);
    wake?.();
  });
  const check = (): void => {
    if (interrupted) throw new Interrupted(interrupted);
  };
  const nap = async (ms: number): Promise<void> => {
    check();
    await Promise.race([d.sleep(ms), new Promise<void>((r) => (wake = r))]);
    wake = null;
    check();
  };

  const wasRunning = await isExitRunning(d);
  if (wasRunning) {
    d.err(
      'survey: exit is already running (not started by this survey); it is recreated with its watchdog probe off, and recreated with the normal probe interval at the end',
    );
  }
  let stopped: string | null = null;
  try {
    // The watchdog's periodic probe is off: the survey probes, and no
    // tunnel is swapped during a watch.
    await up(d, { build: false, recreate: true, extraEnv: { AIRLOCK_PROBE_INTERVAL_MS: '0' }, ...(o.ipr ? { ipr: o.ipr } : {}) }, d.err);
    check();
    neutralIp = await d.lookup(new URL(NEUTRAL_URL).hostname);
    d.err(`survey: neutral request by address uses ${neutralIp ?? 'no address (lookup failed)'}`);
    for (let b = 1; b <= o.builds; b++) {
      check();
      const { row, ready } = await attempt(d, b, o.attemptTimeoutMs ?? 150_000, nap);
      if (ready) {
        const readyMs = d.now();
        const ip = exitIp(d);
        await watch(d, row, readyMs, o.watchS, o.everyS, neutralIp, nap);
        row.exit_ip = await ip;
      }
      finishRow(row);
      rows.push(row);
      save(result(false, null));
      d.err(
        `survey: build ${b}: ${row.outcome}${row.error ? ` (${row.error})` : ''}, gateway ${row.gateway ?? '?'}` +
          (row.outcome === 'ready'
            ? `, setup ${row.setup_ms} + ${row.first_probe_ms} ms, probes ${row.probes_ok}/${row.probes.length}, first failure ${row.first_failure_s ?? 'none'}`
            : ''),
      );
    }
  } catch (e) {
    stopped = e instanceof Interrupted ? `interrupted by ${e.signal}` : `error: ${e instanceof Error ? e.message : String(e)}`;
    throw e;
  } finally {
    save(result(stopped === null, stopped));
    unhook();
    if (o.keep || wasRunning) {
      d.err('survey: recreating exit with the normal probe interval');
      try {
        await startExit(d, {
          build: false,
          recreate: true,
          extraEnv: { AIRLOCK_PROBE_INTERVAL_MS: d.env['AIRLOCK_PROBE_INTERVAL_MS'] || '30000' },
          ...(o.ipr ? { ipr: o.ipr } : {}),
        });
      } catch (e) {
        d.err(`survey: could not restore exit (${e instanceof Error ? e.message : String(e)}); its probe may still be off: run airlock down`);
      }
    } else {
      await down(d).catch((e: unknown) => d.err(`survey: airlock down failed: ${e instanceof Error ? e.message : String(e)}`));
    }
  }
  return { dir, result: result(true, null) };
}
