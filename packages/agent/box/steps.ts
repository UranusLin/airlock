// What a step is, and what it is given.

import type { Attempt, Clock } from './attempts.ts';
import type { Chains } from './chains.ts';
import type { Signer } from './key.ts';

export type StepName = 'identity' | 'mcp-reads' | 'subscribe' | 'pay' | 'evidence';

/** One network operation inside a step (an MCP tool call, a transaction, a subscription). */
export interface Call {
  name: string;
  chain: number | string | null;
  ok: boolean;
  attempts: Attempt[];
  /** What it returned (short, no key). */
  result?: unknown;
  tx?: string | null;
  /** Set when tries were left but the step's time budget ran out ("stopped after 2 of 5 tries: …"). */
  stopped?: string;
}

/** What a step's implementation returns. */
export interface StepOutcome {
  status: 'ok' | 'failed' | 'skipped';
  reason: string | null;
  calls: Call[];
  detail: Record<string, unknown>;
  tx?: string | null;
  chain?: number | string | null;
}

/** One line of agent.json's `steps` (before the host adds flow ids). */
export interface StepRecord {
  step: StepName;
  status: 'ok' | 'failed' | 'skipped';
  reason: string | null;
  /** Set when the step did not run: why ("no key"). */
  skipped?: string;
  tx: string | null;
  chain: number | string | null;
  ms: number;
  /** Unix seconds, box clock (= exit's VM clock). */
  t: number;
  done: number;
  attempts: number;
  failures: number;
  timeouts: number;
  /** `host:port` the step is expected to reach (the flow-log match uses them). */
  destinations: string[];
  calls: Call[];
  detail: Record<string, unknown>;
}

export interface Artifact {
  abi: readonly unknown[];
  bytecode: string;
  /** Deployed address per chain id, if any. */
  deployed: Record<string, string>;
}

export type StepImpl = (ctx: AgentCtx) => Promise<StepOutcome>;

export interface AgentCtx {
  chains: Chains;
  signer: Signer | null;
  clock: Clock;
  /** The routing report to upload and anchor (evidence), if it exists. */
  reportPath: string | null;
  artifacts: { anchor: Artifact; token: Artifact };
  /** Progress, to stderr. */
  say: (line: string) => void;
  /** Replaces a step's implementation (tests). */
  impl?: Partial<Record<StepName, StepImpl>>;
  /** How to start the BNB Chain MCP server (default: the preinstalled @bnb-chain/mcp 1.6.0). */
  mcp?: { cmd: string; args: string[] };
  /** The environment the agent started with (key already removed). */
  env?: Record<string, string | undefined>;
  /** Clock time (ms) after which the current step starts no new try (set per step by runSteps from STEP_BUDGET_MS). */
  deadline?: number;
}

export const hostOf = (url: string): string => {
  const u = new URL(url);
  const port = u.port || (u.protocol === 'https:' || u.protocol === 'wss:' ? '443' : '80');
  return `${u.hostname}:${port}`;
};
