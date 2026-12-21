// `pnpm reproduce` = `airlock reproduce`: up → escape (all four modes) →
// agent → measure → report → evidence (only with a key) → down, into one
// runs/<id>/, with runs/latest updated (a pointer file holding the id, not a
// symlink). Each stage's state, times and flow-log seq range go to
// runs/<id>/reproduce.json as it ends, and progress to a log under the state
// directory, so a run that fails late resumes with
// `pnpm reproduce --from <stage> --run <id>` without redoing earlier stages.
// `down` runs at the end whatever happened; so a resume into escape, agent
// or measure first starts a new tunnel (`up`) and records its setup, keeping
// the earlier one under `resumes`. The exit status is non-zero when a stage failed or any part of
// the report is FAIL.

import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { STAGES } from '@airlock/report';
import type { Manifest, Stage, StageState, TunnelSetup } from '@airlock/report';

export interface StageRunners {
  up: () => Promise<TunnelSetup>;
  escape: (id: string) => Promise<string>;
  agent: (id: string) => Promise<string>;
  measure: (id: string, setup: TunnelSetup | null) => Promise<string>;
  /** Writes flows.jsonl for [from, to] and the report; returns a summary and whether every part said PASS. */
  report: (id: string, from: number, to: number) => Promise<{ note: string; pass: boolean }>;
  /** Only with a key; returns a summary. */
  evidence: (id: string) => Promise<string>;
  down: () => Promise<string>;
}

export interface ReproduceDeps {
  out: string;
  stateDir: string;
  now: () => number;
  err: (line: string) => void;
  /** The flow log's highest seq right now (from the log file). */
  maxSeq: () => number;
  key: boolean;
  runners: StageRunners;
}

export interface ReproduceOpts {
  id: string;
  from?: Stage;
}

export class StageFailed extends Error {
  constructor(
    readonly stage: Stage,
    readonly id: string,
    cause: unknown,
  ) {
    super(`stage ${stage} failed: ${cause instanceof Error ? cause.message : String(cause)}; resume with: pnpm reproduce --from ${stage} --run ${id}`);
  }
}

export function newManifest(id: string, startedIso: string, key: boolean): Manifest {
  const stages = Object.fromEntries(STAGES.map((s) => [s, { status: 'pending' } as StageState])) as Record<Stage, StageState>;
  return { format: 'airlock-reproduce/1', run_id: id, started: startedIso, finished: null, key, tunnel_setup: null, stages };
}

export function maxSeqOf(file: string): number {
  if (!existsSync(file)) return 0;
  let m = 0;
  for (const l of readFileSync(file, 'utf8').split('\n')) {
    const s = /"seq":(\d+)/.exec(l)?.[1];
    if (s && Number(s) > m) m = Number(s);
  }
  return m;
}

export async function reproduce(d: ReproduceDeps, o: ReproduceOpts): Promise<Manifest> {
  const dir = join(d.out, o.id);
  const file = join(dir, 'reproduce.json');
  const iso = () => new Date(d.now()).toISOString();
  mkdirSync(dir, { recursive: true });
  mkdirSync(d.stateDir, { recursive: true });
  const logFile = join(d.stateDir, `reproduce-${o.id}.log`);
  const say = (l: string) => {
    d.err(l);
    appendFileSync(logFile, `${iso()} ${l}\n`);
  };
  let m: Manifest;
  if (o.from) {
    if (!existsSync(file)) throw new Error(`--from ${o.from} needs an existing run: ${file} not found`);
    m = JSON.parse(readFileSync(file, 'utf8')) as Manifest;
  } else {
    if (existsSync(file)) throw new Error(`run ${o.id} exists; resume it with --from <stage> --run ${o.id}`);
    m = newManifest(o.id, iso(), d.key);
  }
  m.key = d.key;
  const save = () => writeFileSync(file, `${JSON.stringify(m, null, 2)}\n`);
  save();
  const start = o.from ? STAGES.indexOf(o.from) : 0;
  // `down` ended the earlier tunnel: a resume into a stage that measures through the tunnel (escape, agent,
  // measure) starts a new one, and the report states its setup. From report or down nothing is measured, so
  // no tunnel is started and tunnel_setup stays; evidence starts exit itself, if needed, without replacing it.
  const restart = o.from === 'escape' || o.from === 'agent' || o.from === 'measure';
  if (restart && o.from) {
    m.resumes = [...(m.resumes ?? []), { from: o.from, at: iso(), previous_tunnel_setup: m.tunnel_setup }];
    save();
  }
  say(`reproduce: run ${o.id}; stages ${[...(restart ? ['up'] : []), ...STAGES.slice(start)].join(' → ')}; log ${logFile}`);

  const runStage = async (s: Stage, f: () => Promise<string>): Promise<void> => {
    const st: StageState = { status: 'running', started: iso(), seq_from: d.maxSeq() + 1 };
    m.stages[s] = st;
    save();
    say(`reproduce: ${s}: started`);
    try {
      st.note = await f();
      st.status = 'done';
      say(`reproduce: ${s}: done${st.note ? ` (${st.note})` : ''}`);
    } catch (e) {
      st.status = 'failed';
      st.note = e instanceof Error ? e.message : String(e);
      say(`reproduce: ${s}: FAILED: ${st.note}`);
      throw new StageFailed(s, o.id, e);
    } finally {
      st.finished = iso();
      st.seq_to = d.maxSeq();
      save();
    }
  };

  const r = d.runners;
  let failure: unknown = null;
  const up = () =>
    runStage('up', async () => {
      const t = await r.up();
      m.tunnel_setup = t;
      return `tunnel ready after ${t.total_ms} ms (build ${t.setup_ms} + first probe ${t.first_probe_ms ?? 0}), generation ${t.generation}${restart ? `; a new tunnel for the resume from ${o.from}` : ''}`;
    });
  try {
    if (restart) await up();
    for (const s of STAGES.slice(start)) {
      if (s === 'down') break;
      switch (s) {
        case 'up':
          await up();
          break;
        case 'escape':
          await runStage(s, () => r.escape(o.id));
          break;
        case 'agent':
          await runStage(s, () => r.agent(o.id));
          break;
        case 'measure':
          await runStage(s, () => r.measure(o.id, m.tunnel_setup));
          break;
        case 'report': {
          const from = Math.min(...STAGES.flatMap((x) => (m.stages[x].seq_from !== undefined && x !== 'report' ? [m.stages[x].seq_from as number] : [])));
          await runStage(s, async () => {
            const rep = await r.report(o.id, Number.isFinite(from) ? from : 1, d.maxSeq());
            m.stages.report.pass = rep.pass;
            return rep.note;
          });
          writeFileSync(join(d.out, 'latest'), `${o.id}\n`);
          say(`reproduce: runs/latest → ${o.id}`);
          break;
        }
        case 'evidence':
          if (!d.key) {
            m.stages.evidence = { status: 'skipped', note: 'no key (AIRLOCK_AGENT_PK not set): the agent.json evidence step says the same' };
            save();
            say('reproduce: evidence: skipped (no key)');
          } else await runStage(s, () => r.evidence(o.id));
          break;
      }
    }
  } catch (e) {
    failure = e;
  } finally {
    try {
      await runStage('down', () => r.down());
    } catch (e) {
      failure ??= e;
    }
    m.finished = iso();
    save();
  }
  if (failure) throw failure;
  say(`reproduce: run ${o.id} complete`);
  return m;
}

/** 1 if a stage failed or any part of the report is FAIL; else 0. */
export function exitCodeOf(m: Manifest): number {
  return Object.values(m.stages).some((s) => s.status === 'failed') || m.stages.report.pass === false ? 1 : 0;
}
