// The live check: on request, the visitor's browser builds its own Nym mixnet
// tunnel with @nymproject/mix-fetch and asks the echo service twice, through
// the tunnel and directly. The answers stay in the page; nothing is sent to us.

import { ECHO_URL } from '../csp.ts';

export const LIVE_TIMEOUT_MS = 60_000;

export interface LiveResult {
  mixnet: string | null;
  mixnetError: string | null;
  direct: string | null;
  directError: string | null;
  setupMs: number;
  mixMs: number | null;
}

type MixModule = typeof import('@nymproject/mix-fetch');

let tunnel: Promise<MixModule> | null = null;

/** One tunnel per page (the SDK allows one), shared by every press of the button. */
function getTunnel(): Promise<MixModule> {
  if (!tunnel) {
    tunnel = import('@nymproject/mix-fetch').then(async (m) => {
      await m.setupMixTunnel();
      return m;
    });
    tunnel.catch(() => {
      // a failed build stays failed: the SDK does not allow a second setup in this page
    });
  }
  return tunnel;
}

let tunnelFailed = false;

/** True after a tunnel build failed in this page; only a reload can try again. */
export function tunnelFailedBefore(): boolean {
  return tunnelFailed;
}

function ipOf(body: string): string | null {
  try {
    const j = JSON.parse(body) as { ip?: unknown };
    return typeof j.ip === 'string' ? j.ip : null;
  } catch {
    return null;
  }
}

function message(e: unknown): string {
  if (e instanceof Error) return `${e.name === 'Error' ? '' : `${e.name}: `}${e.message}`;
  return String(e);
}

function withTimeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`${what} did not finish within ${ms / 1000} s`)), ms);
    p.then(
      (v) => {
        clearTimeout(t);
        resolve(v);
      },
      (e) => {
        clearTimeout(t);
        reject(e);
      },
    );
  });
}

async function direct(): Promise<{ ip: string | null; error: string | null }> {
  try {
    const r = await fetch(ECHO_URL, { cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(15_000) });
    const ip = ipOf(await r.text());
    return ip ? { ip, error: null } : { ip: null, error: `HTTP ${r.status}, no address in the answer` };
  } catch (e) {
    return { ip: null, error: message(e) };
  }
}

/** Runs the check; rejects only if the tunnel cannot be built or the whole check exceeds the limit. */
export async function runLiveCheck(onStage: (stage: 'loading' | 'tunnel' | 'request') => void): Promise<LiveResult> {
  const start = performance.now();
  const directP = direct();
  const work = (async () => {
    onStage('loading');
    const loaded = getTunnel();
    onStage('tunnel');
    let m: MixModule;
    try {
      m = await loaded;
    } catch (e) {
      tunnelFailed = true;
      throw e;
    }
    const setupMs = performance.now() - start;
    onStage('request');
    const t0 = performance.now();
    let mixnet: string | null = null;
    let mixnetError: string | null = null;
    try {
      const r = await m.mixFetch(ECHO_URL, { signal: AbortSignal.timeout(Math.max(5_000, LIVE_TIMEOUT_MS - setupMs)) });
      mixnet = ipOf(await r.text());
      if (!mixnet) mixnetError = `HTTP ${r.status}, no address in the answer`;
    } catch (e) {
      mixnetError = message(e);
    }
    return { mixnet, mixnetError, setupMs, mixMs: mixnet ? performance.now() - t0 : null };
  })();
  const mix = await withTimeout(work, LIVE_TIMEOUT_MS, 'The live check');
  const d = await directP;
  return { ...mix, direct: d.ip, directError: d.error };
}
