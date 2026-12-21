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
  /** Pause before each later try (default 2000 ms); a list gives the pause after try 1, 2, … (its last value repeats). */
  pauseMs?: number | readonly number[];
  /** Clock time (ms) after which no new try starts, the first one included; a try already running keeps its own timeout. */
  deadline?: number;
  clock: Clock;
  redact?: (s: string) => string;
  /** An error message that is itself a timeout (e.g. the MCP server's own "took too long to respond"). */
  timeoutText?: RegExp;
  /** Whether a failed try is worth another (default: always). An answer that is itself a refusal is not. */
  retryIf?: (e: unknown) => boolean;
}

export type Attempted<T> =
  | { ok: true; value: T; attempts: Attempt[] }
  /** `stopped`: tries were left, but the deadline came first. */
  | { ok: false; attempts: Attempt[]; stopped: boolean };

/**
 * How patient the safe operations are (reads, chain-id checks, a socket that
 * can be reopened). Values chosen from the latency.json of runs
 * 20261221-151340 and 20261221-195149 (docs/bnb-stack.md, "Patience"): a
 * failed mixnet sample was followed by a success within 5.5 to 30.5 s
 * (streaks of 1 to 3 failures), and most failures were Node's 10 s connect
 * timeout, so three tries 2 s apart (about 36 s) could all fall inside one
 * bad patch. Five tries with pauses of 2, 5, 10 and 20 s spread over a minute
 * or more. A transaction broadcast is never retried.
 */
export const READ_ATTEMPTS = 5;
export const READ_PAUSES_MS: readonly number[] = [2_000, 5_000, 10_000, 20_000];

const pauseAfter = (p: AttemptOpts['pauseMs'], n: number): number => {
  if (p === undefined) return 2000;
  if (typeof p === 'number') return p;
  return p[Math.min(n - 1, p.length - 1)] ?? 2000;
};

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
  let stopped = false;
  for (let n = 1; n <= o.max; n++) {
    if (o.deadline !== undefined && o.clock.now() >= o.deadline) {
      stopped = true;
      break;
    }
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
      if (n < o.max) {
        const pause = pauseAfter(o.pauseMs, n);
        if (o.deadline !== undefined && o.clock.now() + pause >= o.deadline) {
          stopped = true;
          break;
        }
        await o.clock.sleep(pause);
      }
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, attempts, stopped };
}

/** What a Call records when its tries were cut short by the step's time budget. */
export function stoppedNote(r: { ok: boolean; attempts: Attempt[]; stopped?: boolean }, max: number): { stopped: string } | Record<string, never> {
  if (r.ok || !r.stopped) return {};
  return {
    stopped: r.attempts.length
      ? `stopped after ${r.attempts.length} of ${max} tries: the step's time budget ran out`
      : `not tried: the step's time budget had run out before this call`,
  };
}

export function tally(attempts: readonly Attempt[]): { attempts: number; failures: number; timeouts: number } {
  return { attempts: attempts.length, failures: attempts.filter((a) => !a.ok && !a.pending).length, timeouts: attempts.filter((a) => a.timeout).length };
}
