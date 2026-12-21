// Talking to exit's control endpoint (a Unix socket in .airlock/run). On a
// Linux host the CLI connects to the socket directly; on Docker Desktop
// (macOS) it cannot, so each request goes through a throwaway container with
// no network that mounts the same directory. The rest of the CLI only sees
// `Control`.

import { request as httpRequest } from 'node:http';
import { join } from 'node:path';

import { helperRequest, HELPER_IMAGE } from './compose.js';
import type { Runner } from './proc.js';

export interface ControlResponse {
  status: number;
  body: string;
}

export interface Control {
  request(method: 'GET' | 'POST' | 'DELETE', path: string): Promise<ControlResponse>;
}

/**
 * A control request that did not get an answer. `refused`: nothing listens
 * on the socket (no file, or connection refused), so the socket is stale.
 * `unknown`: something else failed (timeout, the helper container could
 * not run), so nothing can be said about the socket.
 */
export class ControlError extends Error {
  constructor(readonly kind: 'refused' | 'unknown', message: string) {
    super(message);
  }
}

/** `GET /state` as exit serves it (docs/exit.md). */
export interface StateView {
  state: 'connecting' | 'ready' | 'failed';
  setup_ms: number;
  first_probe_ms: number | null;
  exit_ip: string | null;
  ipr: string;
  error: string | null;
  probes_ok: number;
  probes_failed: number;
  last_probe_ms: number | null;
  flowlog_errors: number;
  generation: number;
  flowlog_full: boolean;
  flowlog_dropped: number;
  suppressed: Record<string, number>;
  aaaa_empty: number;
  ipr_connected: string | null;
  /** `sdk_log` when the Nym SDK's connect message named the exit, `unknown` when it was not seen. */
  ipr_source: 'sdk_log' | 'unknown' | null;
  flowlog_failed: boolean;
  last_probe_error: string | null;
  ready_at?: string | null;
  failed_at?: string | null;
  /** Build attempts started, and those that did not go ready. */
  builds?: number;
  build_failures?: number;
  /** One entry per identity tunnel, by label. */
  identities?: Record<string, IdentityView>;
}

/** `identities.<label>` in `GET /state`. */
export interface IdentityView {
  state: 'connecting' | 'ready' | 'failed';
  setup_ms: number;
  first_probe_ms: number | null;
  error: string | null;
  generation: number;
  builds: number;
  build_failures: number;
  probes_ok: number;
  probes_failed: number;
  last_probe_error: string | null;
  ipr_connected: string | null;
  ipr_source: 'sdk_log' | 'unknown' | null;
  ready_at: string | null;
  failed_at: string | null;
}

/** Direct HTTP over the Unix socket. */
export class SocketControl implements Control {
  constructor(readonly socketPath: string, readonly timeoutMs = 60_000) {}

  request(method: 'GET' | 'POST' | 'DELETE', path: string): Promise<ControlResponse> {
    return new Promise((resolve, reject) => {
      const req = httpRequest(
        { socketPath: this.socketPath, method, path, headers: { Host: 'exit', 'Content-Length': 0 } },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }));
          res.on('error', reject);
        },
      );
      req.setTimeout(this.timeoutMs, () => req.destroy(new ControlError('unknown', `control request ${path} timed out`)));
      req.on('error', (e: NodeJS.ErrnoException) => {
        if (e instanceof ControlError) reject(e);
        else if (e.code === 'ECONNREFUSED' || e.code === 'ENOENT') reject(new ControlError('refused', `${this.socketPath}: ${e.code}`));
        else reject(new ControlError('unknown', e.message));
      });
      req.end();
    });
  }
}

/** curl's exit code for "could not connect" (no socket file, or refused). */
const CURL_COULDNT_CONNECT = 7;

/** One throwaway `--network none` container per request, as the socket's owner. */
export class HelperControl implements Control {
  constructor(
    readonly runner: Runner,
    readonly stateDir: string,
    readonly uid: string,
    readonly image = HELPER_IMAGE,
  ) {}

  async request(method: 'GET' | 'POST' | 'DELETE', path: string): Promise<ControlResponse> {
    const r = await this.runner.run(helperRequest(this.stateDir, method, path, this.uid, this.image), 'pipe');
    if (r.code === CURL_COULDNT_CONNECT) {
      throw new ControlError('refused', `nothing listens on the control socket: ${r.stderr.trim()}`);
    }
    if (r.code !== 0) {
      throw new ControlError('unknown', `control socket not reachable: ${r.stderr.trim() || `exit ${r.code}`}`);
    }
    const nl = r.stdout.lastIndexOf('\n');
    const status = Number(r.stdout.slice(nl + 1).trim());
    return { status, body: nl < 0 ? '' : r.stdout.slice(0, nl) };
  }
}

/** The socket on a Linux host, the helper container on macOS (or when asked). */
export function chooseControl(runner: Runner, stateDir: string, env: Record<string, string | undefined>, platform = process.platform): Control {
  const socket = join(stateDir, 'run', 'control.sock');
  if (platform === 'linux' && env['AIRLOCK_CONTROL_HELPER'] !== '1') {
    return new SocketControl(socket);
  }
  // The socket belongs to the uid airlock-exit runs as (compose: AIRLOCK_UID, default 10001).
  return new HelperControl(runner, stateDir, env['AIRLOCK_UID'] || '10001');
}

/** Whether something answers on the control socket: `live`, `refused` (stale), or `unknown`. */
export async function liveness(control: Control): Promise<'live' | 'refused' | 'unknown'> {
  try {
    await control.request('GET', '/state');
    return 'live';
  } catch (e) {
    return e instanceof ControlError && e.kind === 'refused' ? 'refused' : 'unknown';
  }
}

/** `/state`, or null if the endpoint does not answer (exit not up yet). */
export async function getState(control: Control): Promise<StateView | null> {
  try {
    const r = await control.request('GET', '/state');
    if (r.status !== 200) return null;
    return JSON.parse(r.body) as StateView;
  } catch {
    return null;
  }
}
