// identity: registers the agent on the ERC-8004 Identity Registry on BSC
// testnet with the BNB Agent SDK (@bnbagent/sdk 0.6.2), whose `bsc-testnet`
// preset sends through the MegaFuel paymaster when it will sponsor and pays
// gas itself otherwise. Which one happened is read from the mined
// transaction (a sponsored transaction has a zero gas price). The SDK's
// wallet is in memory only (`persist: false`; the SDK's default would write
// an encrypted keystore under ~/.bnbagent). Registration is sent once: a
// second registration would mint a second identity.

import { randomBytes } from 'node:crypto';

import { tryAttempts } from './attempts.ts';
import { hostOf } from './steps.ts';
import type { AgentCtx, Call, StepOutcome } from './steps.ts';
import { checkChain, clientFor, RPC_ATTEMPTS, RPC_TIMEOUT_MS } from './tx.ts';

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

export async function identity(ctx: AgentCtx, network: SdkNetwork = 'bsc-testnet'): Promise<StepOutcome> {
  const signer = ctx.signer;
  if (!signer) return { status: 'skipped', reason: 'no key', calls: [], detail: {} };
  const url = ctx.env?.[AGENT_URL_VAR];
  if (!url || !/^https?:\/\//.test(url)) {
    return { status: 'skipped', reason: `no agent URL: the SDK's registration file needs one http(s) endpoint (set ${AGENT_URL_VAR})`, calls: [], detail: {} };
  }
  const rpc = typeof network === 'string' ? SDK_BSC_TESTNET.rpc : network.rpcUrl;
  const chain = { ...ctx.chains.bsc, rpc };
  const client = clientFor(chain);
  const calls: Call[] = [await checkChain(ctx, client, chain)];
  if (!calls[0]?.ok) return { status: 'failed', reason: 'could not confirm the chain id', calls, detail: {} };
  const { EVMWalletProvider } = await import('@bnbagent/sdk');
  const { AgentEndpoint, ERC8004Agent } = await import('@bnbagent/sdk/erc8004');
  // In memory only; the password protects nothing that is written (persist: false).
  const wallet = new EVMWalletProvider({ password: randomBytes(24).toString('hex'), privateKey: signer.secret(), persist: false });
  const opts = { clock: ctx.clock, redact: signer.redact, timeoutMs: RPC_TIMEOUT_MS };
  const made = await tryAttempts(
    () => ERC8004Agent.create({ walletProvider: wallet, network: network as NonNullable<Parameters<typeof ERC8004Agent.create>[0]['network']> }),
    { ...opts, max: RPC_ATTEMPTS },
  );
  calls.push({ name: 'ERC8004Agent.create', chain: chain.id, ok: made.ok, attempts: made.attempts });
  if (!made.ok) return { status: 'failed', reason: 'the SDK could not connect', calls, detail: {} };
  const agent = made.value;
  const uri = agent.generateAgentUri({
    name: 'airlock-agent',
    description: 'A BNB Chain testnet agent that runs inside Airlock: its only network path is the Nym mixnet.',
    endpoints: [new AgentEndpoint({ name: 'web', endpoint: url })],
  });
  const reg = await tryAttempts(() => agent.registerAgent(uri), { ...opts, timeoutMs: 180_000, max: 1 });
  if (!reg.ok) {
    calls.push({ name: 'registerAgent', chain: chain.id, ok: false, attempts: reg.attempts, tx: null });
    return {
      status: 'failed',
      reason: 'registration failed (sent once; not retried, to avoid a second identity)',
      calls,
      detail: { registry: agent.contractAddress },
    };
  }
  const hash = reg.value.transactionHash;
  const got = await tryAttempts(() => client.getTransaction({ hash }), { ...opts, max: RPC_ATTEMPTS });
  const paid: GasPayer = got.ok ? gasPaidBy(got.value) : 'unknown';
  calls.push({
    name: 'registerAgent',
    chain: chain.id,
    ok: true,
    attempts: [...reg.attempts, ...got.attempts.map((a) => ({ ...a, n: a.n + reg.attempts.length }))],
    tx: hash,
    result: { agent_id: reg.value.agentId, gas: paid },
  });
  return {
    status: 'ok',
    reason: null,
    tx: hash,
    chain: chain.id,
    calls,
    detail: {
      registry: agent.contractAddress,
      agent_url: url,
      agent_id: reg.value.agentId,
      gas: paid,
      sponsorship_tried: typeof network === 'string' ? 'MegaFuel (the SDK preset)' : network.usePaymaster,
      sdk: '@bnbagent/sdk 0.6.2',
    },
  };
}
