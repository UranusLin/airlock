// Running processes: `inherit` hands the terminal to the child (a command in
// the box owns stdin and stdout); `pipe` captures its output.

import { spawn } from 'node:child_process';
import { constants } from 'node:os';

import type { Invocation } from './compose.js';

export interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

export interface Runner {
  run(inv: Invocation, stdio: 'inherit' | 'pipe'): Promise<RunResult>;
}

/** A process that could not be started at all (no `docker` binary, …). */
export class SpawnError extends Error {}

/** The exit code of a child: its own, or 128 + the signal number that ended it. */
export function codeFromExit(code: number | null, signal: NodeJS.Signals | null): number {
  if (code !== null) return code;
  const n = signal ? constants.signals[signal] : undefined;
  return n === undefined ? 1 : 128 + n;
}

/** Commands in the box get a TTY only when both stdin and stdout are terminals. */
export function ttyFor(stdinTty: boolean, stdoutTty: boolean): boolean {
  return stdinTty && stdoutTty;
}

/** Signals passed on to a child that holds the terminal (SIGINT from a terminal reaches it directly). */
const FORWARD: NodeJS.Signals[] = ['SIGTERM', 'SIGHUP'];

export const realRunner: Runner = {
  run(inv, stdio) {
    return new Promise((resolve, reject) => {
      const child = spawn(inv.cmd, inv.args, {
        stdio: stdio === 'inherit' ? 'inherit' : ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, ...inv.env },
      });
      // While a child owns the terminal, a signal to `airlock` ends the
      // child (which decides the exit code), not `airlock` first.
      const handlers: Array<[NodeJS.Signals, () => void]> = [];
      if (stdio === 'inherit') {
        const ignore = (): void => {};
        process.on('SIGINT', ignore);
        handlers.push(['SIGINT', ignore]);
        for (const sig of FORWARD) {
          const fwd = (): void => {
            child.kill(sig);
          };
          process.on(sig, fwd);
          handlers.push([sig, fwd]);
        }
      }
      const done = (): void => {
        for (const [sig, h] of handlers) process.off(sig, h);
      };
      let stdout = '';
      let stderr = '';
      child.stdout?.on('data', (c: Buffer) => (stdout += c.toString('utf8')));
      child.stderr?.on('data', (c: Buffer) => (stderr += c.toString('utf8')));
      child.on('error', (e) => {
        done();
        reject(new SpawnError(`${inv.cmd}: ${e.message}`));
      });
      child.on('close', (code, signal) => {
        done();
        resolve({ code: codeFromExit(code, signal), stdout, stderr });
      });
    });
  },
};
