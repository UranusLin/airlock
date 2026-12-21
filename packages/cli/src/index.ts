#!/usr/bin/env node
// `airlock`: see USAGE in args.ts and README.md.

import { lookup } from 'node:dns/promises';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { parseArgs, USAGE, UsageError } from './args.js';
import { redactor, redecideAgent, runAgent } from '@airlock/agent';
import type { AgentFile } from '@airlock/agent';
import { EscapeInterrupted, hostDirectFromEcho, runEscape, runIdOf, runRedecide } from '@airlock/escape';
import { readFlows, runIdentities, runMeasure, runReport, writeFlowSlice } from '@airlock/report';
import type { IdentitiesFile } from '@airlock/report';
import type { TunnelSetup } from '@airlock/report';

import { exitCodeOf, maxSeqOf, reproduce } from './reproduce.js';

import { dispatch, exitCodeFor, Interrupted, isExitRunning, up, waitReady } from './commands.js';
import type { Deps } from './commands.js';
import { chooseControl } from './control.js';
import { realRunner, ttyFor } from './proc.js';
import { survey } from './survey.js';

/** The repository root: AIRLOCK_ROOT, else the directory above this package. */
export function findRoot(env: NodeJS.ProcessEnv = process.env): string {
  if (env['AIRLOCK_ROOT']) return resolve(env['AIRLOCK_ROOT']);
  let dir = dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 6; i++) {
    if (existsSync(join(dir, 'box', 'compose.yaml'))) return dir;
    dir = dirname(dir);
  }
  return process.cwd();
}

/** runs/latest: a pointer file holding the newest run's id. */
function latestId(out: string): string {
  const f = join(out, 'latest');
  if (!existsSync(f)) throw new Error(`no --run given and no ${f}`);
  return readFileSync(f, 'utf8').trim();
}

async function escape(deps: Deps, out: string, modes: Parameters<typeof runEscape>[1]['modes'], samples: number, id?: string) {
  const r = await runEscape(
    {
      root: deps.root,
      stateDir: deps.stateDir,
      control: deps.control,
      ensureReady: async (ms) => {
        if (!(await isExitRunning(deps))) await up(deps, { build: false }, deps.err);
        else await waitReady(deps, ms);
      },
      err: deps.err,
      now: deps.now,
      sleep: deps.sleep,
      onInterrupt: deps.onInterrupt,
    },
    { modes, out, samples, ...(id ? { id } : {}) },
  );
  deps.err(`escape: ${r.decided.escape.result}; escaped: ${r.decided.escape.headline}`);
  for (const x of r.decided.escape.reasons) deps.err(`escape: FAIL: ${x}`);
  return r;
}

/** One line about the identities check, for progress output. */
function identitiesLine(f: IdentitiesFile): string {
  const c = f.comparison;
  const addr = Object.entries(f.addresses)
    .map(([k, v]) => `${k} ${v.join(', ') || 'none'}`)
    .join('; ');
  return `${c.identities_differ === null ? 'addresses not compared' : c.identities_differ ? 'identity addresses differ' : 'identity addresses the SAME'} (${addr})`;
}

/** What the agent and measurement stages need from the CLI. */
function stageDeps(deps: Deps) {
  return {
    root: deps.root,
    stateDir: deps.stateDir,
    control: deps.control,
    ensureReady: async (ms: number) => {
      if (!(await isExitRunning(deps))) await up(deps, { build: false }, deps.err);
      else await waitReady(deps, ms);
    },
    err: deps.err,
    now: deps.now,
    sleep: deps.sleep,
    onInterrupt: deps.onInterrupt,
  };
}

async function main(argv: string[]): Promise<number> {
  let cmd;
  try {
    cmd = parseArgs(argv);
  } catch (e) {
    if (e instanceof UsageError) {
      process.stderr.write(`airlock: ${e.message}\n\n${USAGE}\n`);
      return 64;
    }
    throw e;
  }
  if (cmd.kind === 'help') {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  const root = findRoot();
  // Resolved once to an absolute path and passed to every compose call.
  const stateDir = resolve(process.env['AIRLOCK_STATE_DIR'] || join(root, '.airlock'));
  const deps: Deps = {
    root,
    stateDir,
    control: chooseControl(realRunner, stateDir, process.env),
    runner: realRunner,
    out: (l) => process.stdout.write(`${l}\n`),
    err: (l) => process.stderr.write(`${l}\n`),
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
    now: () => Date.now(),
    tty: ttyFor(Boolean(process.stdin.isTTY), Boolean(process.stdout.isTTY)),
    env: process.env,
    onInterrupt: (handler) => {
      const sigs: NodeJS.Signals[] = ['SIGINT', 'SIGTERM'];
      for (const s of sigs) process.on(s, handler);
      return () => {
        for (const s of sigs) process.off(s, handler);
      };
    },
    lookup: async (name) => {
      try {
        return (await lookup(name, { family: 4 })).address;
      } catch {
        return null;
      }
    },
  };
  if (cmd.kind === 'redecide') {
    const { dir, decided } = await runRedecide({ root, now: deps.now }, resolve(root, cmd.out), cmd.id);
    deps.err(`escape: re-decided from observations.json: ${decided.escape.result}; escaped: ${decided.escape.headline}`);
    deps.out(join(dir, 'escape.json'));
    return decided.escape.result === 'PASS' ? 0 : 1;
  }
  if (cmd.kind === 'escape') {
    const { dir, decided } = await escape(deps, resolve(root, cmd.out), cmd.modes, cmd.samples);
    deps.out(join(dir, 'escape.json'));
    return decided.escape.result === 'PASS' ? 0 : 1;
  }
  if (cmd.kind === 'measure' || cmd.kind === 'reproduce') {
    // Progress lines can carry program output: this machine's address (in memory only) never reaches the terminal or a log.
    const direct = await hostDirectFromEcho();
    const raw = deps.err;
    deps.err = (l) => raw(direct.reduce((x, ip) => x.split(ip).join('203.0.113.7'), l));
  }
  if (cmd.kind === 'measure') {
    const out = resolve(root, cmd.out);
    const id = cmd.id ?? runIdOf(deps.now());
    if (cmd.only !== 'identities') {
      const { latency, sourceip } = await runMeasure(stageDeps(deps), { out, id, want: cmd.want, cap: cmd.cap });
      deps.err(
        `measure: source IP: ${sourceip.differ ? 'the IPs differ' : 'NOT different or not measured'}; ${latency.flows.map((f) => `${f.id} ${f.skipped ? `skipped (${f.skipped})` : `${f.mixnet?.successes}/${f.mixnet?.attempts} vs ${f.direct?.successes}/${f.direct?.attempts}`}`).join('; ')}`,
      );
      deps.out(join(out, id, 'latency.json'));
    }
    const ids = await runIdentities(stageDeps(deps), { out, id });
    deps.err(`measure: identities: ${identitiesLine(ids)}`);
    if (cmd.only === 'identities') {
      // A run of its own: its slice of the flow log goes beside it (a full run gets it from the report stage).
      const n = writeFlowSlice(join(stateDir, 'log', 'flows.jsonl'), join(out, id), ids.seq_from, ids.seq_to, await hostDirectFromEcho());
      deps.err(`measure: ${n} flow lines (seq ${ids.seq_from} to ${ids.seq_to}) written to flows.jsonl`);
    }
    deps.out(join(out, id, 'identities.json'));
    return 0;
  }
  if (cmd.kind === 'report') {
    const out = resolve(root, cmd.out);
    const id = cmd.id ?? latestId(out);
    const { md, report } = await runReport({ root, now: deps.now }, { out, id });
    for (const p of [report.flows, report.source_ip, report.bypass, report.latency]) deps.err(`report: Result: ${p.result}`);
    deps.out(md);
    return [report.flows, report.source_ip, report.bypass, report.latency].every((p) => p.pass) ? 0 : 1;
  }
  if (cmd.kind === 'reproduce') {
    const out = resolve(root, cmd.out);
    const id = cmd.id ?? runIdOf(deps.now());
    const env = process.env;
    const key = Boolean(env['AIRLOCK_AGENT_PK']?.trim());
    const log = join(stateDir, 'log', 'flows.jsonl');
    const sd = stageDeps(deps);
    const m = await reproduce(
      {
        out,
        stateDir,
        now: deps.now,
        err: deps.err,
        maxSeq: () => maxSeqOf(log),
        key,
        runners: {
          up: async (): Promise<TunnelSetup> => {
            const s = await up(deps, { build: false, recreate: true }, deps.err);
            return {
              setup_ms: s.setup_ms,
              first_probe_ms: s.first_probe_ms ?? null,
              total_ms: s.setup_ms + (s.first_probe_ms ?? 0),
              generation: s.generation,
              at: new Date(deps.now()).toISOString(),
            };
          },
          escape: async (rid) => {
            const { decided } = await escape(deps, out, ['control', 'guard-doc', 'guard-strict', 'box'], cmd.samples, rid);
            return `${decided.escape.result}; ${decided.escape.headline}`;
          },
          agent: async (rid) => {
            const { agent } = await runAgent(sd, { out, id: rid });
            return `${agent.result}; ok ${agent.summary.ok}, skipped ${agent.summary.skipped}, failed ${agent.summary.failed}`;
          },
          measure: async (rid, setup) => {
            const { latency, sourceip } = await runMeasure(sd, { out, id: rid, tunnelSetup: setup });
            const ids = await runIdentities(sd, { out, id: rid });
            return `source IP ${sourceip.differ ? 'differs' : 'NOT different'}; ${latency.flows.filter((f) => !f.skipped && (!f.mixnet?.complete || !f.direct?.complete)).length} incomplete flow(s); identities: ${identitiesLine(ids)}`;
          },
          report: async (rid, from, to) => {
            const pk = process.env['AIRLOCK_AGENT_PK']?.trim();
            const n = writeFlowSlice(log, join(out, rid), from, to, await hostDirectFromEcho(), pk ? redactor(pk) : undefined);
            const { report } = await runReport({ root, now: deps.now }, { out, id: rid });
            const parts = [report.flows, report.source_ip, report.bypass, report.latency];
            for (const p of parts) deps.err(`report: Result: ${p.result}`);
            return { note: `${n} flow lines; ${parts.map((p) => (p.pass ? 'PASS' : 'FAIL')).join(', ')}`, pass: parts.every((p) => p.pass) };
          },
          evidence: async (rid) => {
            const { agent } = await runAgent(sd, { out, id: rid, steps: ['evidence'] });
            return agent.steps.find((s) => s.step === 'evidence')?.status ?? 'no result';
          },
          down: async () => {
            const code = await dispatch(deps, { kind: 'down' });
            if (code !== 0) throw new Error(`airlock down exited ${code}`);
            return 'containers removed';
          },
        },
      },
      { id, ...(cmd.from ? { from: cmd.from } : {}) },
    );
    deps.out(join(out, id));
    return exitCodeOf(m);
  }
  if (cmd.kind === 'agent' && cmd.redecide && cmd.id) {
    const dir = join(resolve(root, cmd.out), cmd.id);
    const before = JSON.parse(readFileSync(join(dir, 'agent.json'), 'utf8')) as AgentFile;
    const after = redecideAgent(before, readFlows(join(dir, 'flows.jsonl')), new Date(deps.now()).toISOString());
    writeFileSync(join(dir, 'agent.json'), `${JSON.stringify(after, null, 2)}\n`);
    deps.err(`agent: re-matched from flows.jsonl: ${after.result}${after.reasons.length ? `: ${after.reasons.join('; ')}` : ''}`);
    deps.out(join(dir, 'agent.json'));
    return after.result === 'PASS' ? 0 : 1;
  }
  if (cmd.kind === 'agent') {
    const { file, agent } = await runAgent(stageDeps(deps), {
      out: resolve(root, cmd.out),
      id: cmd.id ?? runIdOf(deps.now()),
      ...(cmd.steps ? { steps: cmd.steps } : {}),
    });
    deps.err(
      `agent: ${agent.result}; steps ok ${agent.summary.ok}, skipped ${agent.summary.skipped}, failed ${agent.summary.failed}; ${agent.summary.attempts} attempts (${agent.summary.failures} failed, ${agent.summary.timeouts} timed out)`,
    );
    for (const r of agent.reasons) deps.err(`agent: FAIL: ${r}`);
    deps.out(file);
    return agent.result === 'PASS' ? 0 : 1;
  }
  if (cmd.kind === 'survey') {
    const out = resolve(root, cmd.out);
    const { dir } = await survey(deps, { ...cmd, out });
    deps.out(join(dir, 'survey.json'));
    return 0;
  }
  return dispatch(deps, cmd);
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (e: unknown) => {
    process.stderr.write(`airlock: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exit(e instanceof EscapeInterrupted ? exitCodeFor(new Interrupted(e.signal)) : exitCodeFor(e));
  },
);
