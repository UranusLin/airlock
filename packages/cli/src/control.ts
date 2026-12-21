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
  request(method: 'GET' | 'POST', path: string): Promise<ControlResponse>;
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
  last_probe_error: string | null;
}

/** Direct HTTP over the Unix socket. */
export class SocketControl implements Control {
  constructor(readonly socketPath: string, readonly timeoutMs = 60_000) {}

  request(method: 'GET' | 'POST', path: string): Promise<ControlResponse> {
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
      req.setTimeout(this.timeoutMs, () => req.destroy(new Error(`control request ${path} timed out`)));
      req.on('error', reject);
      req.end();
    });
  }
}

/** One throwaway `--network none` container per request. */
export class HelperControl implements Control {
  constructor(
    readonly runner: Runner,
    readonly stateDir: string,
    readonly image = HELPER_IMAGE,
  ) {}

  async request(method: 'GET' | 'POST', path: string): Promise<ControlResponse> {
    const r = await this.runner.run(helperRequest(this.stateDir, method, path, this.image), 'pipe');
    if (r.code !== 0) {
      throw new Error(`control socket not reachable: ${r.stderr.trim() || `curl exit ${r.code}`}`);
    }
    const nl = r.stdout.lastIndexOf('\n');
    const status = Number(r.stdout.slice(nl + 1).trim());
    return { status, body: nl < 0 ? '' : r.stdout.slice(0, nl) };
  }
}

/** The socket on a Linux host, the helper container on macOS (or when asked). */
export function chooseControl(runner: Runner, stateDir: string, platform = process.platform): Control {
  const socket = join(stateDir, 'run', 'control.sock');
  if (platform === 'linux' && process.env['AIRLOCK_CONTROL_HELPER'] !== '1') {
    return new SocketControl(socket);
  }
  return new HelperControl(runner, stateDir);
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
