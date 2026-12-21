// The agent, run inside the box: `node /opt/airlock/agent/run.ts [--steps a,b]`.
// Deterministic (no LLM). Prints one `STEP <json>` line per step as it ends
// and `AGENT <json>` last; progress goes to stderr. Everything printed passes
// through the key's redactor. The host (`airlock agent`) matches the steps to
// flow-log lines and writes runs/<id>/agent.json.

import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { REAL_CLOCK, tally } from './attempts.ts';
import { assertTestnets, CHAINS, configuredIds } from './chains.ts';
import { evidence, evidenceDestinations } from './evidence.ts';
import { identity, identityDestinations } from './identity.ts';
import { loadKey } from './key.ts';
import { pay, payDestinations } from './pay.ts';
import { mcpReads, readsDestinations } from './reads.ts';
import type { AgentCtx, Artifact, StepImpl, StepName, StepRecord } from './steps.ts';
import { subscribe, subscribeDestinations } from './subscribe.ts';

export const ORDER: readonly StepName[] = ['identity', 'mcp-reads', 'subscribe', 'pay', 'evidence'];
/**
 * Each step's time budget: after it, the step starts no new try and no new
 * call. A try already running keeps its own limit (RPC 30 s, MCP 90 s), and
 * two waits are not cut: the receipt of a transaction already broadcast
 * (tx.ts, up to RECEIPT_WAIT_MS) and a first registration (identity.ts). The
 * subscription bounds itself (opening phase plus window). identity,
 * mcp-reads, subscribe and pay, the agent stage of `pnpm reproduce`, budget
 * 8.5 minutes; docs/bnb-stack.md ("Patience") gives the worst case.
 */
export const STEP_BUDGET_MS: Readonly<Record<StepName, number>> = {
  identity: 120_000,
  'mcp-reads': 150_000,
  subscribe: 120_000,
  pay: 120_000,
  evidence: 300_000,
};

/** Steps that sign: skipped without a key. */
export const SIGNING: ReadonlySet<StepName> = new Set(['identity', 'pay', 'evidence']);

const IMPL: Record<StepName, StepImpl> = {
  identity: (c) => identity(c),
  'mcp-reads': mcpReads,
  subscribe: (c) => subscribe(c),
  pay,
  evidence: (c) => evidence(c),
};

function destinations(ctx: AgentCtx, s: StepName): string[] {
  switch (s) {
    case 'identity':
      return identityDestinations();
    case 'mcp-reads':
      return readsDestinations(ctx);
    case 'subscribe':
      return subscribeDestinations(ctx);
    case 'pay':
      return payDestinations(ctx);
    case 'evidence':
      return evidenceDestinations(ctx);
  }
}

export async function runSteps(ctx: AgentCtx, steps: readonly StepName[], onStep: (r: StepRecord) => void = () => {}): Promise<StepRecord[]> {
  const redact = ctx.signer?.redact ?? ((s: string) => s);
  const out: StepRecord[] = [];
  for (const step of ORDER.filter((s) => steps.includes(s))) {
    const t0 = ctx.clock.now();
    const base = { step, t: t0 / 1000, destinations: destinations(ctx, step) };
    let rec: StepRecord;
    if (SIGNING.has(step) && !ctx.signer) {
      rec = {
        ...base,
        status: 'skipped',
        reason: 'no key',
        skipped: 'no key',
        tx: null,
        chain: null,
        ms: 0,
        done: t0 / 1000,
        attempts: 0,
        failures: 0,
        timeouts: 0,
        calls: [],
        detail: {},
      };
    } else {
      ctx.say(`agent: ${step}`);
      try {
        const o = await (ctx.impl?.[step] ?? IMPL[step])({ ...ctx, deadline: t0 + STEP_BUDGET_MS[step] });
        const all = o.calls.flatMap((c) => c.attempts);
        rec = {
          ...base,
          status: o.status,
          reason: o.reason,
          ...(o.status === 'skipped' && o.reason ? { skipped: o.reason } : {}),
          tx: o.tx ?? null,
          chain: o.chain ?? null,
          ms: ctx.clock.now() - t0,
          done: ctx.clock.now() / 1000,
          ...tally(all),
          calls: o.calls,
          detail: o.detail,
        };
      } catch (e) {
        rec = {
          ...base,
          status: 'failed',
          reason: redact(e instanceof Error ? e.message : String(e)).slice(0, 500),
          tx: null,
          chain: null,
          ms: ctx.clock.now() - t0,
          done: ctx.clock.now() / 1000,
          attempts: 0,
          failures: 0,
          timeouts: 0,
          calls: [],
          detail: {},
        };
      }
    }
    // Belt and braces: nothing leaves this function with the key in it.
    rec = JSON.parse(redact(JSON.stringify(rec))) as StepRecord;
    out.push(rec);
    onStep(rec);
  }
  return out;
}

function artifact(dir: string, name: string): Artifact {
  const a = JSON.parse(readFileSync(`${dir}/${name}.json`, 'utf8')) as Artifact;
  return { abi: a.abi, bytecode: a.bytecode, deployed: a.deployed ?? {} };
}

async function main(argv: string[]): Promise<number> {
  const i = argv.indexOf('--steps');
  const steps = (i >= 0 ? (argv[i + 1] ?? '') : ORDER.join(',')).split(',').filter((s): s is StepName => (ORDER as readonly string[]).includes(s));
  const env = process.env as Record<string, string | undefined>;
  const signer = loadKey(env);
  assertTestnets(configuredIds(CHAINS));
  const redact = signer?.redact ?? ((s: string) => s);
  const reportPath = env['AIRLOCK_REPORT'] && existsSync(env['AIRLOCK_REPORT']) ? env['AIRLOCK_REPORT'] : null;
  const artDir = env['AIRLOCK_ARTIFACTS'] ?? '/opt/airlock/contracts';
  const ctx: AgentCtx = {
    chains: CHAINS,
    signer,
    clock: REAL_CLOCK,
    reportPath,
    artifacts: { anchor: artifact(artDir, 'EvidenceAnchor'), token: artifact(artDir, 'AirlockTestToken') },
    say: (l) => process.stderr.write(`${redact(l)}\n`),
    env,
  };
  ctx.say(`agent: node ${process.version}; key ${signer ? 'present' : 'absent: signing steps are skipped'}; chains ${configuredIds(CHAINS).join(', ')}`);
  const t = Date.now() / 1000;
  const recs = await runSteps(ctx, steps, (r) => process.stdout.write(`STEP ${JSON.stringify(r)}\n`));
  const meta = {
    node: process.version,
    key: signer !== null,
    address: signer?.address ?? null,
    chains: configuredIds(CHAINS),
    steps: recs.map((r) => r.step),
    t,
    done: Date.now() / 1000,
  };
  process.stdout.write(`AGENT ${redact(JSON.stringify(meta))}\n`);
  return 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main(process.argv.slice(2)).then(
    (c) => process.exit(c),
    (e: unknown) => {
      process.stderr.write(`agent: ${e instanceof Error ? e.message : String(e)}\n`);
      process.exit(1);
    },
  );
}
