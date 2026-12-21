// The docker commands `airlock` runs, as data (so tests can check them
// without Docker). Every box command is a fresh `compose run --rm --no-deps`
// container: box-entry.sh drops every capability and runs the command as uid
// 1000. `compose exec box` is never used for user code (it would keep the
// entry's capabilities).

import { join } from 'node:path';

export interface Invocation {
  cmd: string;
  args: string[];
  /** Extra environment for this process (merged over the CLI's own). */
  env?: Record<string, string>;
}

/** The image the helper container uses to reach the control socket. */
export const HELPER_IMAGE = 'airlock-box:dev';

function compose(root: string, file: 'compose.yaml' | 'compose.control.yaml'): string[] {
  return ['compose', '-f', join(root, 'box', file), '--progress', 'quiet'];
}

/** Starts `exit` alone (detached). */
export function upExit(
  root: string,
  opts: { build: boolean; recreate?: boolean; env: Record<string, string> },
): Invocation {
  const args = [...compose(root, 'compose.yaml'), 'up', '-d'];
  if (opts.build) args.push('--build');
  if (opts.recreate) args.push('--force-recreate');
  args.push('exit');
  return { cmd: 'docker', args, env: opts.env };
}

/** Lists the running `exit` container (empty output: not running). */
export function exitRunning(root: string): Invocation {
  return { cmd: 'docker', args: [...compose(root, 'compose.yaml'), 'ps', '--status', 'running', '-q', 'exit'] };
}

/** Stops and removes both projects (box and control). */
export function downAll(root: string): Invocation[] {
  return [
    { cmd: 'docker', args: [...compose(root, 'compose.yaml'), 'down', '--remove-orphans'] },
    { cmd: 'docker', args: [...compose(root, 'compose.control.yaml'), 'down', '--remove-orphans'] },
  ];
}

function runArgs(mode: 'box' | 'control', argv: string[], tty: boolean): string[] {
  const args = ['run', '--rm'];
  if (mode === 'box') args.push('--no-deps');
  if (!tty) args.push('-T');
  args.push('-e', `AIRLOCK_RUN_MODE=${mode}`, 'box', ...argv);
  return args;
}

/** Runs `argv` once in the box (sealed network, exit is its only way out). */
export function runBox(root: string, argv: string[], tty: boolean): Invocation {
  return { cmd: 'docker', args: [...compose(root, 'compose.yaml'), ...runArgs('box', argv, tty)] };
}

/** Runs `argv` once in the control container (same image, ordinary network). */
export function runControl(root: string, argv: string[], tty: boolean): Invocation {
  return { cmd: 'docker', args: [...compose(root, 'compose.control.yaml'), ...runArgs('control', argv, tty)] };
}

/**
 * One HTTP request to the control socket from a throwaway container with no
 * network (Docker Desktop cannot connect to a Unix socket made inside its VM
 * from macOS). The last line of the output is the HTTP status.
 */
export function helperRequest(stateDir: string, method: string, path: string, image = HELPER_IMAGE): Invocation {
  return {
    cmd: 'docker',
    args: [
      'run', '--rm', '--network', 'none',
      '-v', `${join(stateDir, 'run')}:/run/airlock`,
      '--entrypoint', 'curl', image,
      '-sS', '-m', '60', '-X', method, '-w', '\\n%{http_code}',
      '--unix-socket', '/run/airlock/control.sock', `http://exit${path}`,
    ],
  };
}
