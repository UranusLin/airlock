// The agent's key, when the owner supplies one: read only from
// AIRLOCK_AGENT_PK in the box's environment (passed by name, never by value,
// on the docker command line), removed from that environment at once so no
// child inherits it, never logged, never written to a file. Without it the
// signing steps are skipped.

import { privateKeyToAccount } from 'viem/accounts';
import type { PrivateKeyAccount } from 'viem/accounts';

export const KEY_VAR = 'AIRLOCK_AGENT_PK';

export interface Signer {
  address: `0x${string}`;
  account: PrivateKeyAccount;
  /** For the BNB Agent SDK's in-memory wallet (persist: false) only. */
  readonly secret: () => `0x${string}`;
  redact: (s: string) => string;
}

export function redactor(secret: string): (s: string) => string {
  const bare = secret.replace(/^0x/i, '');
  if (bare.length < 16) return (s) => s;
  const re = new RegExp(`(0x)?${bare}`, 'gi');
  return (s) => s.replace(re, '[redacted]');
}

/** The key from `env` (deleted from it), or null when absent. */
export function loadKey(env: Record<string, string | undefined>): Signer | null {
  const raw = env[KEY_VAR];
  delete env[KEY_VAR];
  if (raw === undefined || raw.trim() === '') return null;
  const v = raw.trim();
  if (!/^(0x)?[0-9a-fA-F]{64}$/.test(v)) {
    throw new Error(`${KEY_VAR} is set but is not a 32-byte hex private key (its value is not shown)`);
  }
  const hex = (v.startsWith('0x') ? v : `0x${v}`) as `0x${string}`;
  const account = privateKeyToAccount(hex);
  return { address: account.address, account, secret: () => hex, redact: redactor(hex) };
}

/** The environment for a child process: no key under either name. */
export function childEnv(env: Record<string, string | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) {
    if (k === KEY_VAR || k === 'PRIVATE_KEY' || v === undefined) continue;
    out[k] = v;
  }
  return out;
}
