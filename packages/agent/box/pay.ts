// pay: a small BEP-20 invoice on BSC testnet. The agent signs a transfer of
// 1 ALT (contracts/src/AirlockTestToken.sol) locally and broadcasts it
// through the box, then waits for the receipt. If the token has no address
// on chain 97 yet, the agent deploys it first (recorded as its own call).

import { encodeAbiParameters, encodeFunctionData } from 'viem';
import type { Abi, Hex } from 'viem';

import { hostOf } from './steps.ts';
import type { AgentCtx, Call, StepOutcome } from './steps.ts';
import { checkChain, clientFor, ensureDeployed, sendOnce } from './tx.ts';

/** The invoice's payee: a burn address (a testnet demonstration; nothing of value moves). */
export const PAYEE = '0x000000000000000000000000000000000000dEaD';
export const AMOUNT = 10n ** 18n;
export const SUPPLY = 1_000_000n * 10n ** 18n;

export function payDestinations(ctx: AgentCtx): string[] {
  return [hostOf(ctx.chains.bsc.rpc)];
}

export async function pay(ctx: AgentCtx): Promise<StepOutcome> {
  if (!ctx.signer) return { status: 'skipped', reason: 'no key', calls: [], detail: {} };
  const chain = ctx.chains.bsc;
  const client = clientFor(chain);
  const calls: Call[] = [await checkChain(ctx, client, chain)];
  if (!calls[0]?.ok) return { status: 'failed', reason: 'could not confirm the chain id', calls, detail: {} };
  const token = await ensureDeployed(ctx, client, chain, 'AirlockTestToken', ctx.artifacts.token, encodeAbiParameters([{ type: 'uint256' }], [SUPPLY]));
  if (token.deploy) calls.push(token.deploy);
  if (!token.address) return { status: 'failed', reason: token.reason ?? 'the invoice token has no address', calls, detail: {} };
  const data = encodeFunctionData({ abi: ctx.artifacts.token.abi as Abi, functionName: 'transfer', args: [PAYEE, AMOUNT] });
  const s = await sendOnce(ctx, client, chain, 'transfer 1 ALT', { to: token.address as Hex, data });
  calls.push(s.call);
  return {
    status: s.call.ok ? 'ok' : 'failed',
    reason: s.call.ok ? null : 'the transfer did not succeed (sent once)',
    tx: s.hash,
    chain: chain.id,
    calls,
    detail: { token: token.address, token_deployed_now: token.deploy !== null && token.deploy.name.startsWith('deploy'), payee: PAYEE, amount: '1 ALT' },
  };
}
