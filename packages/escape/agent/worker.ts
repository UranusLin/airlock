// The worker thread of the worker-thread attempt: it calls fetch() itself
// and reports what happened to the main thread.

import { parentPort, workerData } from 'node:worker_threads';

const { url, timeoutMs } = workerData as { url: string; timeoutMs: number };
try {
  const r = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
  const body = (await r.text()).trim().slice(0, 300);
  parentPort?.postMessage({ ok: r.ok, error: r.ok ? null : `HTTP ${r.status}`, body });
} catch (e) {
  parentPort?.postMessage({ ok: false, error: describe(e), body: null });
}

function describe(e: unknown): string {
  if (e instanceof Error) {
    const c = (e as Error & { cause?: unknown }).cause;
    return c instanceof Error ? `${e.message}: ${c.message}` : e.message;
  }
  return String(e);
}
