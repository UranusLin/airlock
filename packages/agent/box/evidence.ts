// evidence: the SHA-256 of the routing report is anchored on BSC testnet
// (contracts/src/EvidenceAnchor.sol, deployed first on a chain where it has no
// address yet). That anchor is what the step requires (plan, "Rulings after
// the first keyed run"). Two extras are recorded beside it, each attempted only
// when it can be done, each with its own outcome in `detail`:
//   - the same anchor on opBNB testnet, only when the agent address has a
//     balance on chain 5611 (otherwise skipped: "no balance on chain 5611");
//   - the report uploaded to Greenfield testnet by the unmodified BNB Chain
//     MCP server's gnfd tools (the key in that server's environment as
//     PRIVATE_KEY, never in a tool argument), only when the address has a
//     balance on Greenfield, and create_file only after create_bucket made the
//     bucket (or it existed). While @bnb-chain/mcp 1.6.0 is pinned it is not
//     attempted at all: its gnfd_create_file fails before any network use
//     (docs/bnb-stack.md). The balance is still read (a read, without the key)
//     and kept in `detail`; the packaging reason is the one given.
// The step is ok when the chain-97 anchor succeeded; its reason then names
// every extra not done and why.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { encodeFunctionData } from 'viem';
import type { Abi, Hex } from 'viem';

import { stoppedNote, tryAttempts } from './attempts.ts';
import type { EvmChain } from './chains.ts';
import { childEnv } from './key.ts';
import { MCP_DEFAULT, MCP_PACKAGE, McpClient, UPLOAD_BROKEN, UPLOAD_BROKEN_REASON } from './mcp.ts';
import { MCP_ATTEMPTS, mcpCall } from './reads.ts';
import { hostOf } from './steps.ts';
import type { AgentCtx, Call, StepOutcome } from './steps.ts';
import { checkChain, clientFor, ensureDeployed, readOpts, RPC_ATTEMPTS, sendOnce } from './tx.ts';

export function evidenceDestinations(ctx: AgentCtx): string[] {
  return [hostOf(ctx.chains.bsc.rpc), hostOf(ctx.chains.opbnb.rpc), hostOf(ctx.chains.greenfield.tendermint)];
}

export const sha256Hex = (b: Uint8Array): Hex => `0x${createHash('sha256').update(b).digest('hex')}`;

export interface AnchorOutcome {
  done: boolean;
  contract: string | null;
  /** The anchor transaction. */
  tx: Hex | null;
  /** The EvidenceAnchor deployment, when this step deployed it. */
  deploy_tx: Hex | null;
  /** Why it was not done (or not attempted). */
  reason: string | null;
}

export interface GreenfieldOutcome {
  /** Whether the bucket and upload were tried at all. */
  attempted: boolean;
  bucket: string;
  object: string | null;
  /** True only when gnfd_create_file answered without an error. */
  uploaded: boolean;
  reason: string | null;
  /** The address's BNB balance on Greenfield testnet (smallest unit), when it could be read. */
  balance?: string | null;
}

const lastError = (c: Call | undefined): string => (c?.attempts[c.attempts.length - 1]?.error ?? 'no answer').slice(0, 300);

async function anchorOn(ctx: AgentCtx, chain: EvmChain, hash: Hex, opts: { needBalance: boolean }): Promise<{ calls: Call[]; out: AnchorOutcome }> {
  const client = clientFor(chain);
  const calls: Call[] = [await checkChain(ctx, client, chain)];
  const no = (reason: string): { calls: Call[]; out: AnchorOutcome } => ({ calls, out: { done: false, contract: null, tx: null, deploy_tx: null, reason } });
  if (!calls[0]?.ok) return no(`could not confirm the chain id of chain ${chain.id}`);
  if (opts.needBalance) {
    const who = ctx.signer!.address;
    const b = await tryAttempts(() => client.getBalance({ address: who }), { ...readOpts(ctx), redact: ctx.signer!.redact });
    calls.push({
      name: 'eth_getBalance',
      chain: chain.id,
      ok: b.ok,
      attempts: b.attempts,
      ...(b.ok ? { result: { wei: b.value.toString() } } : stoppedNote(b, RPC_ATTEMPTS)),
    });
    if (!b.ok) return no(`could not read the balance on chain ${chain.id}`);
    if (b.value === 0n) return no(`no balance on chain ${chain.id}`);
  }
  const a = await ensureDeployed(ctx, client, chain, 'EvidenceAnchor', ctx.artifacts.anchor);
  if (a.deploy) calls.push(a.deploy);
  const deployTx = a.deploy?.name.startsWith('deploy') && a.deploy.tx ? (a.deploy.tx as Hex) : null;
  if (!a.address) return { calls, out: { done: false, contract: null, tx: null, deploy_tx: deployTx, reason: a.reason ?? 'EvidenceAnchor has no address' } };
  const s = await sendOnce(ctx, client, chain, `anchor sha256 on ${chain.id}`, {
    to: a.address,
    data: encodeFunctionData({ abi: ctx.artifacts.anchor.abi as Abi, functionName: 'anchor', args: [hash] }),
  });
  calls.push(s.call);
  return {
    calls,
    out: {
      done: s.call.ok,
      contract: a.address,
      tx: s.call.ok ? s.hash : null,
      deploy_tx: deployTx,
      reason: s.call.ok ? null : `the anchor transaction did not succeed (sent once): ${lastError(s.call)}`,
    },
  };
}

async function greenfield(ctx: AgentCtx, reportPath: string, uploadWorks: boolean): Promise<{ calls: Call[]; out: GreenfieldOutcome }> {
  const signer = ctx.signer!;
  const bucket = `airlock-evidence-${signer.address.slice(2, 10).toLowerCase()}`;
  const object = reportPath.split('/').pop() ?? null;
  const calls: Call[] = [];
  let balance: string | null = null;
  const out = (attempted: boolean, uploaded: boolean, reason: string | null): { calls: Call[]; out: GreenfieldOutcome } => ({
    calls,
    out: { attempted, bucket, object, uploaded, reason, balance },
  });
  const net = ctx.chains.greenfield.mcpNetwork;
  const gid = ctx.chains.greenfield.id;
  // The key goes to the server only when it may be used to upload.
  const mcp = new McpClient(ctx.mcp ?? MCP_DEFAULT, uploadWorks ? { ...childEnv(ctx.env ?? {}), PRIVATE_KEY: signer.secret() } : childEnv(ctx.env ?? {}));
  try {
    const init = await tryAttempts((s) => mcp.initialize(s), { max: 1, timeoutMs: 30_000, clock: ctx.clock, redact: signer.redact });
    calls.push({ name: 'initialize', chain: null, ok: init.ok, attempts: init.attempts });
    if (!init.ok) return out(false, false, 'the MCP server did not start');
    // A read: tried like every read. Without BNB on Greenfield the account does not exist there and nothing can be stored.
    // With the upload not attempted, the balance is only a fact for `detail`: one try.
    const bal = await mcpCall(
      ctx,
      mcp,
      { name: 'gnfd_get_account_balance', tool: 'gnfd_get_account_balance', chain: gid, args: { network: net, address: signer.address, privateKey: '' } },
      uploadWorks ? MCP_ATTEMPTS : 1,
    );
    calls.push(bal);
    const amount = bal.ok ? (/"amount"\s*:\s*"?(\d+)/.exec(JSON.stringify(bal.result ?? ''))?.[1] ?? '0') : null;
    balance = amount;
    if (!uploadWorks) return out(false, false, UPLOAD_BROKEN_REASON);
    if (amount === null) return out(false, false, `could not read the balance on Greenfield testnet: ${lastError(bal)}`);
    if (BigInt(amount) === 0n) return out(false, false, 'no balance on Greenfield testnet');
    // Writes: one try each.
    const b = await mcpCall(ctx, mcp, { name: 'gnfd_create_bucket', tool: 'gnfd_create_bucket', chain: gid, args: { network: net, bucketName: bucket } }, 1);
    calls.push(b);
    if (!b.ok && !/already exists/i.test(lastError(b))) return out(true, false, `the bucket could not be created, so no upload was tried: ${lastError(b)}`);
    const f = await mcpCall(
      ctx,
      mcp,
      { name: 'gnfd_create_file', tool: 'gnfd_create_file', chain: gid, args: { network: net, bucketName: bucket, filePath: reportPath } },
      1,
    );
    calls.push(f);
    return f.ok ? out(true, true, null) : out(true, false, `gnfd_create_file failed: ${lastError(f)}`);
  } finally {
    mcp.close();
  }
}

export async function evidence(ctx: AgentCtx, opts: { greenfield?: boolean; uploadWorks?: boolean } = {}): Promise<StepOutcome> {
  const signer = ctx.signer;
  if (!signer) return { status: 'skipped', reason: 'no key', calls: [], detail: {} };
  if (!ctx.reportPath) return { status: 'skipped', reason: 'no routing report yet (evidence runs after `airlock report`)', calls: [], detail: {} };
  const bytes = readFileSync(ctx.reportPath);
  const hash = sha256Hex(bytes);
  const calls: Call[] = [];

  const required = await anchorOn(ctx, ctx.chains.bsc, hash, { needBalance: false });
  calls.push(...required.calls);
  const op = await anchorOn(ctx, ctx.chains.opbnb, hash, { needBalance: true });
  calls.push(...op.calls);
  let gf: GreenfieldOutcome;
  if (opts.greenfield === false) {
    gf = { attempted: false, bucket: '', object: null, uploaded: false, reason: 'not asked for' };
  } else {
    const g = await greenfield(ctx, ctx.reportPath, opts.uploadWorks ?? !UPLOAD_BROKEN.has(MCP_PACKAGE.version));
    calls.push(...g.calls);
    gf = g.out;
  }

  const notDone = [...(op.out.done ? [] : [`opBNB anchor not done: ${op.out.reason}`]), ...(gf.uploaded ? [] : [`Greenfield upload not done: ${gf.reason}`])];
  const ok = required.out.done;
  const extras = notDone.length ? `; extras: ${notDone.join('; ')}` : '; extras: opBNB anchor and Greenfield upload done';
  return {
    status: ok ? 'ok' : 'failed',
    reason: ok ? `anchor on chain 97 done${extras}` : `anchor on chain 97 not done: ${required.out.reason}${extras}`,
    tx: required.out.tx,
    chain: required.out.tx ? ctx.chains.bsc.id : null,
    calls,
    detail: {
      sha256: hash,
      bytes: bytes.length,
      required: 'the anchor on chain 97',
      anchors: { [String(ctx.chains.bsc.id)]: required.out, [String(ctx.chains.opbnb.id)]: op.out },
      greenfield: gf,
      extras_not_done: notDone,
    },
  };
}
