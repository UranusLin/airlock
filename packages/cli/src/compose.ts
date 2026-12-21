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

/**
 * The image the helper container uses to reach the control socket, fully
 * qualified: with `--pull never` only the local build (compose's
 * `airlock-box:dev`, which Docker names the same) can be used.
 */
export const HELPER_IMAGE = 'docker.io/library/airlock-box:dev';

/** Where the compose files are, and the absolute state directory they mount. */
export interface Where {
  root: string;
  stateDir: string;
}

function compose(w: Where, file: 'compose.yaml' | 'compose.control.yaml'): string[] {
  return ['compose', '-f', join(w.root, 'box', file), '--progress', 'quiet'];
}

/** Every compose call gets the same absolute state directory (a relative one would be read against box/). */
function env(w: Where, extra: Record<string, string> = {}): Record<string, string> {
  return { AIRLOCK_STATE_DIR: w.stateDir, ...extra };
}

/** Starts `exit` alone (detached). */
export function upExit(w: Where, opts: { build: boolean; recreate?: boolean; env: Record<string, string> }): Invocation {
  const args = [...compose(w, 'compose.yaml'), 'up', '-d'];
  if (opts.build) args.push('--build');
  if (opts.recreate) args.push('--force-recreate');
  args.push('exit');
  return { cmd: 'docker', args, env: env(w, opts.env) };
}

/** Lists the running `exit` container (empty output: not running). */
export function exitRunning(w: Where): Invocation {
  return { cmd: 'docker', args: [...compose(w, 'compose.yaml'), 'ps', '--status', 'running', '-q', 'exit'], env: env(w) };
}

/** Stops and removes both projects (box and control). */
export function downAll(w: Where): Invocation[] {
  return [
    { cmd: 'docker', args: [...compose(w, 'compose.yaml'), 'down', '--remove-orphans'], env: env(w) },
    { cmd: 'docker', args: [...compose(w, 'compose.control.yaml'), 'down', '--remove-orphans'], env: env(w) },
  ];
}

function runArgs(mode: 'box' | 'control', argv: string[], tty: boolean, extra: string[]): string[] {
  const args = ['run', '--rm'];
  if (mode === 'box') args.push('--no-deps');
  if (!tty) args.push('-T');
  args.push(...extra, '-e', `AIRLOCK_RUN_MODE=${mode}`, 'box', ...argv);
  return args;
}

/** Runs `argv` once in the box (sealed network, exit is its only way out). `extra`: more `compose run` options. */
export function runBox(w: Where, argv: string[], tty: boolean, extra: string[] = []): Invocation {
  return { cmd: 'docker', args: [...compose(w, 'compose.yaml'), ...runArgs('box', argv, tty, extra)], env: env(w) };
}

/** The guard container's network (made by `airlock escape` / `run --guard`, bridge `airlesc0`). */
export const ESCAPE_NETWORK = 'airlock-escape';

/** Creates the guard containers' network unless it exists. */
export function escapeNetwork(): Invocation {
  return { cmd: 'docker', args: ['network', 'create', '-o', 'com.docker.network.bridge.name=airlesc0', ESCAPE_NETWORK] };
}

/**
 * Runs `argv` once in a guard container: the box image on an ordinary
 * network, with every Node process started with a guard preloaded
 * (NODE_OPTIONS): `doc` = packages/escape/agent/guard-doc.ts, Nym's
 * documented Node bypass check (detects, stops nothing); `strict` =
 * guard-strict.ts, Airlock's enforcing port.
 */
export function runGuard(w: Where, variant: 'doc' | 'strict', argv: string[], tty: boolean): Invocation {
  const args = ['compose', '-f', join(w.root, 'box', 'compose.escape.yaml'), '--progress', 'quiet', 'run', '--rm'];
  if (!tty) args.push('-T');
  args.push('-e', `AIRLOCK_RUN_MODE=guard-${variant}`, '-e', `NODE_OPTIONS=--import=/opt/airlock/escape/guard-${variant}.ts`, 'box', ...argv);
  return { cmd: 'docker', args, env: env(w) };
}

/** Runs `argv` once in the control container (same image, ordinary network). */
export function runControl(w: Where, argv: string[], tty: boolean, extra: string[] = []): Invocation {
  return { cmd: 'docker', args: [...compose(w, 'compose.control.yaml'), ...runArgs('control', argv, tty, extra)], env: env(w) };
}

/**
 * One HTTP request to the control socket from a throwaway container with no
 * network (Docker Desktop cannot connect to a Unix socket made inside its VM
 * from macOS). The last line of the output is the HTTP status.
 */
export function helperRequest(stateDir: string, method: string, path: string, uid: string, image = HELPER_IMAGE): Invocation {
  return {
    cmd: 'docker',
    args: [
      'run',
      '--rm',
      '--pull',
      'never',
      '--network',
      'none',
      '--cap-drop',
      'ALL',
      '--read-only',
      '--user',
      `${uid}:${uid}`,
      '-v',
      `${join(stateDir, 'run')}:/run/airlock`,
      '--entrypoint',
      'curl',
      image,
      '-sS',
      '-m',
      '60',
      '-X',
      method,
      '-w',
      '\\n%{http_code}',
      '--unix-socket',
      '/run/airlock/control.sock',
      `http://exit${path}`,
    ],
  };
}
