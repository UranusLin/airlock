// The step records as the host reads them (box/steps.ts is the in-box
// source of truth; test/host.test.ts checks the two agree). The host does
// not import box/ code: that runs inside the box.

export type StepName = 'identity' | 'mcp-reads' | 'subscribe' | 'pay' | 'evidence';
export const ORDER: readonly StepName[] = ['identity', 'mcp-reads', 'subscribe', 'pay', 'evidence'];

export interface Attempt {
  n: number;
  t: number;
  done: number;
  ok: boolean;
  timeout: boolean;
  error: string | null;
  pending?: boolean;
}

export interface Call {
  name: string;
  chain: number | string | null;
  ok: boolean;
  attempts: Attempt[];
  result?: unknown;
  tx?: string | null;
  stopped?: string;
}

export interface StepRecord {
  step: StepName;
  status: 'ok' | 'failed' | 'skipped';
  reason: string | null;
  skipped?: string;
  tx: string | null;
  chain: number | string | null;
  ms: number;
  t: number;
  done: number;
  attempts: number;
  failures: number;
  timeouts: number;
  destinations: string[];
  calls: Call[];
  detail: Record<string, unknown>;
}

/** Replaces the key, with or without 0x, in any case (same rule as box/key.ts). */
export function redactor(secret: string): (s: string) => string {
  const bare = secret.replace(/^0x/i, '');
  if (bare.length < 16) return (s) => s;
  const re = new RegExp(`(0x)?${bare}`, 'gi');
  return (s) => s.replace(re, '[redacted]');
}
