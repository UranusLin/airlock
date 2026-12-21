// identity: registers the agent on the ERC-8004 Identity Registry on BSC
// testnet with the BNB Agent SDK (@bnbagent/sdk 0.6.2), whose `bsc-testnet`
// preset sends through the MegaFuel paymaster when it will sponsor and pays
// gas itself otherwise. Which one happened is read from the mined
// transaction (a sponsored transaction has a zero gas price). The SDK's
// wallet is in memory only (`persist: false`; the SDK's default would write
// an encrypted keystore under ~/.bnbagent).
//
// Registration is sent once: a second registration would mint a second
// identity. So the registry is read first (balanceOf the agent address): an
// address that already holds an identity is not registered again, and the
// step is ok, "already registered". The registry is not enumerable and the
// SDK's RPC refuses eth_getLogs, so the agent id cannot be found from the
// address alone; an id recorded in erc8004-agents.json is checked with
// ownerOf and its token URI read. The SDK's registerAgent (register, then
// setAgentURI) cannot be cancelled: when it has not finished after
// REGISTER_WAIT_MS the agent keeps waiting for it for up to
// LOOKUP_AFTER_MS while it reads the registry, and decides from the
// registry, never by sending again.

import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';

import type { PublicClient } from 'viem';

import { stoppedNote, tryAttempts } from './attempts.ts';
import type { Attempt } from './attempts.ts';
import { hostOf } from './steps.ts';
import type { AgentCtx, Call, StepOutcome } from './steps.ts';
import { checkChain, clientFor, readOpts, RPC_ATTEMPTS } from './tx.ts';

/** The SDK's `bsc-testnet` preset (checked in docs/bnb-stack.md). */
export const SDK_BSC_TESTNET = {
  rpc: 'https://data-seed-prebsc-2-s2.binance.org:8545',
  paymaster: 'https://bsc-megafuel-testnet.nodereal.io',
  registry: '0x8004A818BFB912233c491871b3d84c89A494BD9e',
};

export function identityDestinations(): string[] {
  return [hostOf(SDK_BSC_TESTNET.rpc), hostOf(SDK_BSC_TESTNET.paymaster)];
}

export type GasPayer = 'sponsored' | 'self-paid' | 'unknown';

/** Who paid: a zero gas price means the paymaster sponsored it. */
export function gasPaidBy(tx: { gasPrice?: bigint | null | undefined; maxFeePerGas?: bigint | null | undefined }): GasPayer {
  const p = tx.gasPrice ?? tx.maxFeePerGas;
  if (p === undefined || p === null) return 'unknown';
  return p === 0n ? 'sponsored' : 'self-paid';
}

/** The SDK network: its preset by name, or (tests) a concrete config. */
export type SdkNetwork =
  | string
  | {
      name: string;
      chainId: number;
      rpcUrl: string;
      paymasterUrl?: string;
      usePaymaster: boolean;
      registryContract: string;
      commerceContract: string;
      routerContract: string;
      policyContract: string;
    };

/**
 * The SDK requires one endpoint (an http(s) URL) in the registration file.
 * The agent has no public endpoint of its own, so the owner names one
 * (AIRLOCK_AGENT_URL, e.g. the project page); without it the step is skipped.
 */
export const AGENT_URL_VAR = 'AIRLOCK_AGENT_URL';

/**
 * How long the SDK's registerAgent is awaited: in run 20261221-195149 its
 * register transaction was mined about 140 s after the call and its
 * setAgentURI about 130 s later, after the 180 s the agent waited then.
 */
export const REGISTER_WAIT_MS = 300_000;
/** After that: how long the agent keeps waiting for the SDK while it reads the registry, and how often it reads. */
export const LOOKUP_AFTER_MS = 60_000;
export const LOOKUP_EVERY_MS = 10_000;

const REGISTRY_ABI = [
  { type: 'function', name: 'balanceOf', stateMutability: 'view', inputs: [{ name: 'owner', type: 'address' }], outputs: [{ name: '', type: 'uint256' }] },
  { type: 'function', name: 'ownerOf', stateMutability: 'view', inputs: [{ name: 'id', type: 'uint256' }], outputs: [{ name: '', type: 'address' }] },
  { type: 'function', name: 'tokenURI', stateMutability: 'view', inputs: [{ name: 'id', type: 'uint256' }], outputs: [{ name: '', type: 'string' }] },
] as const;

/** Agent ids recorded for an address on chain 97 (lower-case address → id and the registration transaction). */
export type KnownAgents = Record<string, { agent_id: number; tx: string | null }>;

export function knownAgents(): KnownAgents {
  try {
    const f = JSON.parse(readFileSync(new URL('./erc8004-agents.json', import.meta.url), 'utf8')) as { '97'?: KnownAgents };
    return f['97'] ?? {};
  } catch {
    return {};
  }
}

type SdkAgent = Awaited<ReturnType<(typeof import('@bnbagent/sdk/erc8004'))['ERC8004Agent']['create']>>;
type Registered = Awaited<ReturnType<SdkAgent['registerAgent']>>;
/** How the registration is sent (tests replace it). */
export type RegisterFn = (agent: SdkAgent, uri: string) => Promise<Registered>;

export interface IdentityOpts {
  known?: KnownAgents;
  register?: RegisterFn;
  registerWaitMs?: number;
  lookupAfterMs?: number;
  lookupEveryMs?: number;
}

interface Lookup {
  calls: Call[];
  /** null: the registry could not be read. */
  balance: bigint | null;
  agentId: number | null;
  agentIdNote: string | null;
  tokenUri: string | null;
  ownerChecked: boolean;
  recordedTx: string | null;
}

/** Reads the registry for `who`: balanceOf, then (for a recorded id) ownerOf and tokenURI. Reads only. */
async function lookup(ctx: AgentCtx, client: PublicClient, registry: `0x${string}`, who: `0x${string}`, known: KnownAgents, label: string): Promise<Lookup> {
  const opts = { ...readOpts(ctx), ...(ctx.signer ? { redact: ctx.signer.redact } : {}) };
  const read = <T>(fn: string, args: readonly unknown[]) =>
    tryAttempts(
      () => client.readContract({ address: registry, abi: REGISTRY_ABI, functionName: fn as 'balanceOf', args: args as [`0x${string}`] }) as Promise<T>,
      opts,
    );
  const b = await read<bigint>('balanceOf', [who]);
  const calls: Call[] = [
    {
      name: `balanceOf (${label})`,
      chain: 97,
      ok: b.ok,
      attempts: b.attempts,
      ...(b.ok ? { result: { balance: b.value.toString() } } : stoppedNote(b, RPC_ATTEMPTS)),
    },
  ];
  const out: Lookup = { calls, balance: b.ok ? b.value : null, agentId: null, agentIdNote: null, tokenUri: null, ownerChecked: false, recordedTx: null };
  if (!b.ok || b.value === 0n) return out;
  const rec = known[who.toLowerCase()];
  if (!rec) {
    out.agentIdNote = 'not recorded for this address in erc8004-agents.json (the registry is not enumerable and the RPC refuses eth_getLogs)';
    return out;
  }
  out.recordedTx = rec.tx;
  const o = await read<string>('ownerOf', [BigInt(rec.agent_id)]);
  calls.push({
    name: `ownerOf ${rec.agent_id}`,
    chain: 97,
    ok: o.ok,
    attempts: o.attempts,
    ...(o.ok ? { result: { owner: o.value } } : stoppedNote(o, RPC_ATTEMPTS)),
  });
  if (!o.ok) {
    out.agentIdNote = `recorded as ${rec.agent_id}, but ownerOf could not be read`;
    return out;
  }
  if (o.value.toLowerCase() !== who.toLowerCase()) {
    out.agentIdNote = `recorded as ${rec.agent_id}, but its owner is ${o.value}, not this address`;
    return out;
  }
  out.agentId = rec.agent_id;
  out.ownerChecked = true;
  const u = await read<string>('tokenURI', [BigInt(rec.agent_id)]);
  calls.push({
    name: `tokenURI ${rec.agent_id}`,
    chain: 97,
    ok: u.ok,
    attempts: u.attempts,
    ...(u.ok ? { result: { length: u.value.length } } : stoppedNote(u, RPC_ATTEMPTS)),
  });
  if (u.ok) out.tokenUri = u.value;
  return out;
}

const idDetail = (l: Lookup) => ({
  balance: l.balance === null ? null : l.balance.toString(),
  agent_id: l.agentId,
  ...(l.agentIdNote ? { agent_id_note: l.agentIdNote } : {}),
  owner_checked: l.ownerChecked,
  token_uri: l.tokenUri,
  ...(l.recordedTx ? { registered_tx: l.recordedTx } : {}),
});

const realSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export async function identity(ctx: AgentCtx, network: SdkNetwork = 'bsc-testnet', o: IdentityOpts = {}): Promise<StepOutcome> {
  const signer = ctx.signer;
  if (!signer) return { status: 'skipped', reason: 'no key', calls: [], detail: {} };
  const url = ctx.env?.[AGENT_URL_VAR];
  if (!url || !/^https?:\/\//.test(url)) {
    return { status: 'skipped', reason: `no agent URL: the SDK's registration file needs one http(s) endpoint (set ${AGENT_URL_VAR})`, calls: [], detail: {} };
  }
  const known = o.known ?? knownAgents();
  const rpc = typeof network === 'string' ? SDK_BSC_TESTNET.rpc : network.rpcUrl;
  const registry = (typeof network === 'string' ? SDK_BSC_TESTNET.registry : network.registryContract) as `0x${string}`;
  const chain = { ...ctx.chains.bsc, rpc };
  const client = clientFor(chain);
  const calls: Call[] = [await checkChain(ctx, client, chain)];
  if (!calls[0]?.ok) return { status: 'failed', reason: 'could not confirm the chain id', calls, detail: {} };
  const base = { registry, agent_url: url, sdk: '@bnbagent/sdk 0.6.2' };

  // Already registered? Then nothing is sent.
  const before = await lookup(ctx, client, registry, signer.address, known, 'before registering');
  calls.push(...before.calls);
  if (before.balance === null) {
    return {
      status: 'failed',
      reason: 'could not read the registry, so nothing was registered (a second registration would mint a second identity)',
      calls,
      detail: base,
    };
  }
  if (before.balance > 0n) {
    return {
      status: 'ok',
      reason: `already registered: the registry shows ${before.balance} identit${before.balance === 1n ? 'y' : 'ies'} for the agent address; no new registration`,
      tx: null,
      chain: chain.id,
      calls,
      detail: { ...base, ...idDetail(before) },
    };
  }

  const { EVMWalletProvider } = await import('@bnbagent/sdk');
  const { AgentEndpoint, ERC8004Agent } = await import('@bnbagent/sdk/erc8004');
  // In memory only; the password protects nothing that is written (persist: false).
  const wallet = new EVMWalletProvider({ password: randomBytes(24).toString('hex'), privateKey: signer.secret(), persist: false });
  const made = await tryAttempts(
    () => ERC8004Agent.create({ walletProvider: wallet, network: network as NonNullable<Parameters<typeof ERC8004Agent.create>[0]['network']> }),
    { ...readOpts(ctx), redact: signer.redact },
  );
  calls.push({ name: 'ERC8004Agent.create', chain: chain.id, ok: made.ok, attempts: made.attempts, ...stoppedNote(made, RPC_ATTEMPTS) });
  if (!made.ok) return { status: 'failed', reason: 'the SDK could not connect', calls, detail: base };
  const agent = made.value;
  const uri = agent.generateAgentUri({
    name: 'airlock-agent',
    description: 'A BNB Chain testnet agent that runs inside Airlock: its only network path is the Nym mixnet.',
    endpoints: [new AgentEndpoint({ name: 'web', endpoint: url })],
  });

  // Sent once. The promise is kept: after the wait the agent goes on waiting for it while it reads the registry.
  const waitMs = o.registerWaitMs ?? REGISTER_WAIT_MS;
  const t = ctx.clock.now() / 1000;
  let settled: { ok: true; value: Registered } | { ok: false; error: string } | null = null;
  const pending = (o.register ?? ((a, u) => a.registerAgent(u)))(agent, uri).then(
    (value) => (settled = { ok: true, value }),
    (e: unknown) => (settled = { ok: false, error: signer.redact(e instanceof Error ? e.message : String(e)).slice(0, 500) }),
  );
  await Promise.race([pending, realSleep(waitMs)]);
  const timedOut = settled === null;
  // Once a registration has been sent, the reads that decide what happened are not cut by the step's budget.
  const { deadline: _spent, ...unbounded } = ctx;
  let after: Lookup | null = null;
  if (timedOut) {
    const until = Date.now() + (o.lookupAfterMs ?? LOOKUP_AFTER_MS);
    while (settled === null && Date.now() < until) {
      after = await lookup(unbounded, client, registry, signer.address, known, 'after the wait');
      calls.push(...after.calls);
      if (settled !== null) break;
      await Promise.race([pending, realSleep(Math.max(0, Math.min(o.lookupEveryMs ?? LOOKUP_EVERY_MS, until - Date.now())))]);
    }
  }
  const s = settled as { ok: true; value: Registered } | { ok: false; error: string } | null;
  const regAttempt: Attempt = {
    n: 1,
    t,
    done: ctx.clock.now() / 1000,
    ok: s?.ok === true,
    timeout: timedOut,
    error:
      s?.ok === true
        ? null
        : s
          ? s.error
          : `did not finish within ${Math.round(waitMs / 1000)} s (+${Math.round((o.lookupAfterMs ?? LOOKUP_AFTER_MS) / 1000)} s while the registry was read)`,
  };

  if (s?.ok) {
    const hash = s.value.transactionHash;
    const got = await tryAttempts(() => client.getTransaction({ hash }), { ...readOpts(unbounded), redact: signer.redact });
    const paid: GasPayer = got.ok ? gasPaidBy(got.value) : 'unknown';
    calls.push({
      name: 'registerAgent',
      chain: chain.id,
      ok: true,
      attempts: [regAttempt, ...got.attempts.map((a) => ({ ...a, n: a.n + 1 }))],
      tx: hash,
      result: { agent_id: s.value.agentId, gas: paid },
    });
    return {
      status: 'ok',
      reason: timedOut ? `registered; the SDK finished only after the ${Math.round(waitMs / 1000)} s wait` : null,
      tx: hash,
      chain: chain.id,
      calls,
      detail: {
        ...base,
        agent_id: s.value.agentId,
        gas: paid,
        sponsorship_tried: typeof network === 'string' ? 'MegaFuel (the SDK preset)' : network.usePaymaster,
      },
    };
  }

  // Not finished, or an error: the registry decides. Never sent again.
  calls.push({ name: 'registerAgent', chain: chain.id, ok: false, attempts: [regAttempt], tx: null });
  const last = after ?? (await lookup(unbounded, client, registry, signer.address, known, 'after the error'));
  if (!after) calls.push(...last.calls);
  const what = s ? `registration reported an error (${s.error.slice(0, 200)})` : `registration did not finish within ${Math.round(waitMs / 1000)} s`;
  if (last.balance !== null && last.balance > 0n) {
    return {
      status: 'ok',
      reason: `${what}, but the registry shows ${last.balance} identit${last.balance === 1n ? 'y' : 'ies'} for the agent address: registered; transaction hash not known to the agent${s ? '' : '; the SDK call was still running when the step ended'}`,
      tx: null,
      chain: chain.id,
      calls,
      detail: { ...base, ...idDetail(last), sdk_still_running: s === null },
    };
  }
  return {
    status: 'failed',
    reason: `${what}, and the registry shows ${last.balance === null ? 'nothing (it could not be read)' : 'no identity for the agent address'} (sent once; not retried, to avoid a second identity)`,
    calls,
    detail: { ...base, sdk_still_running: s === null },
  };
}
