// Every network call the agent makes goes through `tryAttempts`: the mixnet
// is lossy, so a call may be tried again, but every try is recorded (when,
// how long, failed or timed out, the error) and nothing retries silently.
// viem transports are created with `retryCount: 0` for the same reason.

export interface Clock {
  /** Milliseconds since the epoch. */
  now(): number;
  sleep(ms: number): Promise<void>;
}

export const REAL_CLOCK: Clock = { now: () => Date.now(), sleep: (ms) => new Promise((r) => setTimeout(r, ms)) };

export interface Attempt {
  n: number;
  /** Unix seconds (the box's clock, the same VM clock as exit's flow log). */
  t: number;
  done: number;
  ok: boolean;
  timeout: boolean;
  error: string | null;
  /** A poll that found nothing yet (a receipt not mined): not a failure. */
  pending?: boolean;
}

export class AttemptTimeout extends Error {
  constructor(ms: number) {
    super(`timed out after ${ms} ms`);
  }
}

export interface AttemptOpts {
  max: number;
  timeoutMs: number;
  /** Pause between tries (default 2000 ms). */
  pauseMs?: number;
  clock: Clock;
  redact?: (s: string) => string;
  /** An error message that is itself a timeout (e.g. the MCP server's own "took too long to respond"). */
  timeoutText?: RegExp;
  /** Whether a failed try is worth another (default: always). An answer that is itself a refusal is not. */
  retryIf?: (e: unknown) => boolean;
}

export type Attempted<T> = { ok: true; value: T; attempts: Attempt[] } | { ok: false; attempts: Attempt[] };

function message(e: unknown): string {
  if (e instanceof Error) {
    const cause = (e as { cause?: unknown }).cause;
    const c = cause instanceof Error ? `: ${cause.message}${(cause as { code?: string }).code ? ` (${(cause as { code?: string }).code})` : ''}` : '';
    return `${e.message}${c}`;
  }
  return String(e);
}

/** Runs `fn` up to `max` times, each with its own timeout (the signal aborts). */
export async function tryAttempts<T>(fn: (signal: AbortSignal) => Promise<T>, o: AttemptOpts): Promise<Attempted<T>> {
  const attempts: Attempt[] = [];
  const redact = o.redact ?? ((s: string) => s);
  for (let n = 1; n <= o.max; n++) {
    const ac = new AbortController();
    const t = o.clock.now() / 1000;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, rej) => {
      timer = setTimeout(() => {
        const e = new AttemptTimeout(o.timeoutMs);
        ac.abort(e);
        rej(e);
      }, o.timeoutMs);
    });
    try {
      const value = await Promise.race([fn(ac.signal), timeout]);
      attempts.push({ n, t, done: o.clock.now() / 1000, ok: true, timeout: false, error: null });
      return { ok: true, value, attempts };
    } catch (e) {
      const text = message(e);
      const isTimeout = e instanceof AttemptTimeout || ac.signal.reason instanceof AttemptTimeout || (o.timeoutText?.test(text) ?? false);
      attempts.push({ n, t, done: o.clock.now() / 1000, ok: false, timeout: isTimeout, error: redact(text).slice(0, 500) });
      if (o.retryIf && !o.retryIf(e)) break;
      if (n < o.max) await o.clock.sleep(o.pauseMs ?? 2000);
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, attempts };
}

export function tally(attempts: readonly Attempt[]): { attempts: number; failures: number; timeouts: number } {
  return { attempts: attempts.length, failures: attempts.filter((a) => !a.ok && !a.pending).length, timeouts: attempts.filter((a) => a.timeout).length };
}
