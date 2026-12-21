#!/usr/bin/env node
// `airlock`: see USAGE in args.ts and README.md.

import { lookup } from 'node:dns/promises';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { parseArgs, USAGE, UsageError } from './args.js';
import { runAgent } from '@airlock/agent';
import { EscapeInterrupted, runEscape, runIdOf, runRedecide } from '@airlock/escape';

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
    const { dir, decided } = await runEscape(
      {
        root,
        stateDir,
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
      { modes: cmd.modes, out: resolve(root, cmd.out), samples: cmd.samples },
    );
    deps.err(`escape: ${decided.escape.result}; escaped: ${decided.escape.headline}`);
    for (const r of decided.escape.reasons) deps.err(`escape: FAIL: ${r}`);
    deps.out(join(dir, 'escape.json'));
    return decided.escape.result === 'PASS' ? 0 : 1;
  }
  if (cmd.kind === 'agent') {
    const { file, agent } = await runAgent(stageDeps(deps), { out: resolve(root, cmd.out), id: cmd.id ?? runIdOf(deps.now()), ...(cmd.steps ? { steps: cmd.steps } : {}) });
    deps.err(`agent: ${agent.result}; steps ok ${agent.summary.ok}, skipped ${agent.summary.skipped}, failed ${agent.summary.failed}; ${agent.summary.attempts} attempts (${agent.summary.failures} failed, ${agent.summary.timeouts} timed out)`);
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
