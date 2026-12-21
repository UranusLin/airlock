// Signing on BSC testnet and opBNB testnet: prepared over RPC (retried,
// recorded), signed locally with the agent's key, broadcast exactly once
// (`eth_sendRawTransaction`; a lost broadcast is never blindly resent: the
// hash is known before sending, so the receipt is looked up by it), then the
// receipt is polled (each poll recorded; "not mined yet" is pending, not a
// failure). Every request carries `retryCount: 0`, so viem never retries on
// its own.

import { createPublicClient, defineChain, http, keccak256 } from 'viem';
import type { Abi, Hex, PublicClient, TransactionReceipt } from 'viem';

import { tryAttempts } from './attempts.ts';
import type { Attempt } from './attempts.ts';
import type { EvmChain } from './chains.ts';
import type { AgentCtx, Artifact, Call } from './steps.ts';

export const RPC_TIMEOUT_MS = 30_000;
export const RPC_ATTEMPTS = 3;
export const RECEIPT_POLLS = 40;
export const RECEIPT_EVERY_MS = 3_000;

export function clientFor(chain: EvmChain): PublicClient {
  const c = defineChain({ id: chain.id, name: chain.name, nativeCurrency: { name: 'tBNB', symbol: 'tBNB', decimals: 18 }, rpcUrls: { default: { http: [chain.rpc] } } });
  return createPublicClient({ chain: c, transport: http(chain.rpc, { retryCount: 0, timeout: RPC_TIMEOUT_MS }) }) as PublicClient;
}

/** eth_chainId must be the expected testnet before anything is signed. */
export async function checkChain(ctx: AgentCtx, client: PublicClient, chain: EvmChain): Promise<Call> {
  const r = await tryAttempts(
    async () => {
      const id = await client.getChainId();
      if (id !== chain.id) throw new Error(`the RPC reported chain id ${id}, expected ${chain.id}; refusing to sign`);
      return id;
    },
    { max: RPC_ATTEMPTS, timeoutMs: RPC_TIMEOUT_MS, clock: ctx.clock, ...(ctx.signer ? { redact: ctx.signer.redact } : {}) },
  );
  return { name: 'eth_chainId', chain: chain.id, ok: r.ok, attempts: r.attempts };
}

export interface Sent {
  call: Call;
  receipt: TransactionReceipt | null;
  hash: Hex | null;
}

/**
 * Prepares, signs and broadcasts one transaction, then waits for its receipt.
 * `req`: `to`+`data` for a call, or `data` alone for a deployment.
 */
export async function sendOnce(ctx: AgentCtx, client: PublicClient, chain: EvmChain, name: string, req: { to?: Hex; data: Hex; value?: bigint }): Promise<Sent> {
  const signer = ctx.signer;
  if (!signer) throw new Error('no key');
  const redact = signer.redact;
  const opts = { clock: ctx.clock, redact, timeoutMs: RPC_TIMEOUT_MS };
  const attempts: Attempt[] = [];
  const prep = await tryAttempts(
    () =>
      client.prepareTransactionRequest({
        account: signer.account,
        chain: client.chain,
        ...(req.to ? { to: req.to } : {}),
        data: req.data,
        value: req.value ?? 0n,
        type: 'legacy',
      }),
    { ...opts, max: RPC_ATTEMPTS },
  );
  attempts.push(...prep.attempts);
  if (!prep.ok) return { call: { name, chain: chain.id, ok: false, attempts, tx: null }, receipt: null, hash: null };
  const signed = await signer.account.signTransaction(prep.value as Parameters<typeof signer.account.signTransaction>[0]);
  const hash = keccak256(signed);
  const sent = await tryAttempts(() => client.sendRawTransaction({ serializedTransaction: signed }), { ...opts, max: 1 });
  attempts.push(...sent.attempts.map((a) => ({ ...a, n: attempts.length + a.n })));
  // Sent or not, the hash is known: look the receipt up by it (a broadcast whose answer was lost may still have landed).
  let receipt: TransactionReceipt | null = null;
  for (let i = 1; i <= RECEIPT_POLLS; i++) {
    const t = ctx.clock.now() / 1000;
    try {
      receipt = await Promise.race([
        client.getTransactionReceipt({ hash }),
        new Promise<never>((_, rej) => setTimeout(() => rej(new Error(`timed out after ${RPC_TIMEOUT_MS} ms`)), RPC_TIMEOUT_MS)),
      ]);
      attempts.push({ n: attempts.length + 1, t, done: ctx.clock.now() / 1000, ok: true, timeout: false, error: null });
      break;
    } catch (e) {
      const msg = redact(e instanceof Error ? e.message : String(e));
      const notYet = /could not be found|not found/i.test(msg);
      attempts.push({ n: attempts.length + 1, t, done: ctx.clock.now() / 1000, ok: false, timeout: /timed out/.test(msg), error: notYet ? 'receipt not found yet' : msg.slice(0, 300), ...(notYet ? { pending: true } : {}) });
      if (!sent.ok && i >= 5 && notYet) break; // the broadcast failed and nothing landed after five polls
    }
    await ctx.clock.sleep(RECEIPT_EVERY_MS);
  }
  const ok = receipt !== null && receipt.status === 'success';
  return {
    call: { name, chain: chain.id, ok, attempts, tx: receipt || sent.ok ? hash : null, result: receipt ? { status: receipt.status, block: Number(receipt.blockNumber), gas_used: Number(receipt.gasUsed) } : null },
    receipt,
    hash: receipt || sent.ok ? hash : null,
  };
}

/** The artifact's address on `chain`, deploying it first when it has none (needs the key). */
export async function ensureDeployed(ctx: AgentCtx, client: PublicClient, chain: EvmChain, label: string, art: Artifact, ctorData: Hex = '0x'): Promise<{ address: Hex | null; deploy: Call | null }> {
  const known = art.deployed[String(chain.id)];
  if (known) return { address: known as Hex, deploy: null };
  const data = `${art.bytecode}${ctorData.slice(2)}` as Hex;
  const s = await sendOnce(ctx, client, chain, `deploy ${label}`, { data });
  const address = s.receipt?.contractAddress ?? null;
  return { address: address as Hex | null, deploy: s.call };
}

export type { Abi };
