// Running processes: `inherit` hands the terminal to the child (a command in
// the box owns stdin and stdout); `pipe` captures its output.

import { spawn } from 'node:child_process';

import type { Invocation } from './compose.js';

export interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

export interface Runner {
  run(inv: Invocation, stdio: 'inherit' | 'pipe'): Promise<RunResult>;
}

export const realRunner: Runner = {
  run(inv, stdio) {
    return new Promise((resolve, reject) => {
      const child = spawn(inv.cmd, inv.args, {
        stdio: stdio === 'inherit' ? 'inherit' : ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, ...inv.env },
      });
      let stdout = '';
      let stderr = '';
      child.stdout?.on('data', (c: Buffer) => (stdout += c.toString('utf8')));
      child.stderr?.on('data', (c: Buffer) => (stderr += c.toString('utf8')));
      child.on('error', reject);
      child.on('close', (code, signal) => {
        resolve({ code: code ?? (signal ? 128 + 15 : 1), stdout, stderr });
      });
    });
  },
};
