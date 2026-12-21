// evidence: the routing report goes to Greenfield testnet (uploaded by the
// unmodified BNB Chain MCP server's gnfd tools, the key in that server's
// environment as PRIVATE_KEY, never in a tool argument) and its SHA-256 is
// anchored on BSC testnet and opBNB testnet (contracts/src/EvidenceAnchor.sol,
// deployed first on a chain where it has no address yet).

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { encodeFunctionData } from 'viem';
import type { Abi, Hex } from 'viem';

import type { EvmChain } from './chains.ts';
import { childEnv } from './key.ts';
import { MCP_DEFAULT, McpClient } from './mcp.ts';
import { mcpCall } from './reads.ts';
import { hostOf } from './steps.ts';
import type { AgentCtx, Call, StepOutcome } from './steps.ts';
import { checkChain, clientFor, ensureDeployed, sendOnce } from './tx.ts';
import { tryAttempts } from './attempts.ts';

export function evidenceDestinations(ctx: AgentCtx): string[] {
  return [hostOf(ctx.chains.bsc.rpc), hostOf(ctx.chains.opbnb.rpc), hostOf(ctx.chains.greenfield.tendermint)];
}

export const sha256Hex = (b: Uint8Array): Hex => `0x${createHash('sha256').update(b).digest('hex')}`;

async function anchorOn(ctx: AgentCtx, chain: EvmChain, hash: Hex): Promise<{ calls: Call[]; tx: Hex | null; address: string | null }> {
  const client = clientFor(chain);
  const calls: Call[] = [await checkChain(ctx, client, chain)];
  if (!calls[0]?.ok) return { calls, tx: null, address: null };
  const a = await ensureDeployed(ctx, client, chain, 'EvidenceAnchor', ctx.artifacts.anchor);
  if (a.deploy) calls.push(a.deploy);
  if (!a.address) return { calls, tx: null, address: null };
  const s = await sendOnce(ctx, client, chain, `anchor sha256 on ${chain.id}`, {
    to: a.address,
    data: encodeFunctionData({ abi: ctx.artifacts.anchor.abi as Abi, functionName: 'anchor', args: [hash] }),
  });
  calls.push(s.call);
  return { calls, tx: s.call.ok ? s.hash : null, address: a.address };
}

export async function evidence(ctx: AgentCtx, opts: { greenfield?: boolean } = {}): Promise<StepOutcome> {
  const signer = ctx.signer;
  if (!signer) return { status: 'skipped', reason: 'no key', calls: [], detail: {} };
  if (!ctx.reportPath) return { status: 'skipped', reason: 'no routing report yet (evidence runs after `airlock report`)', calls: [], detail: {} };
  const bytes = readFileSync(ctx.reportPath);
  const hash = sha256Hex(bytes);
  const calls: Call[] = [];
  const detail: Record<string, unknown> = { sha256: hash, bytes: bytes.length };
  if (opts.greenfield !== false) {
    const bucket = `airlock-evidence-${signer.address.slice(2, 10).toLowerCase()}`;
    const mcp = new McpClient(ctx.mcp ?? MCP_DEFAULT, { ...childEnv(ctx.env ?? {}), PRIVATE_KEY: signer.secret() });
    try {
      const init = await tryAttempts((s) => mcp.initialize(s), { max: 1, timeoutMs: 30_000, clock: ctx.clock, redact: signer.redact });
      calls.push({ name: 'initialize', chain: null, ok: init.ok, attempts: init.attempts });
      if (init.ok) {
        // Creating a bucket that exists fails; the upload then decides.
        calls.push(
          await mcpCall(
            ctx,
            mcp,
            {
              name: 'gnfd_create_bucket',
              tool: 'gnfd_create_bucket',
              chain: ctx.chains.greenfield.id,
              args: { network: ctx.chains.greenfield.mcpNetwork, bucketName: bucket },
            },
            1,
          ),
        );
        calls.push(
          await mcpCall(
            ctx,
            mcp,
            {
              name: 'gnfd_create_file',
              tool: 'gnfd_create_file',
              chain: ctx.chains.greenfield.id,
              args: { network: ctx.chains.greenfield.mcpNetwork, bucketName: bucket, filePath: ctx.reportPath },
            },
            1,
          ),
        );
      }
    } finally {
      mcp.close();
    }
    detail['greenfield'] = {
      bucket,
      object: ctx.reportPath.split('/').pop(),
      uploaded: calls[calls.length - 1]?.ok === true && calls[calls.length - 1]?.name === 'gnfd_create_file',
    };
  }
  const anchors: Record<string, unknown> = {};
  let tx: Hex | null = null;
  for (const chain of [ctx.chains.bsc, ctx.chains.opbnb]) {
    const r = await anchorOn(ctx, chain, hash);
    calls.push(...r.calls);
    anchors[String(chain.id)] = { contract: r.address, tx: r.tx };
    tx ??= r.tx;
  }
  detail['anchors'] = anchors;
  const anchoredBoth = Object.values(anchors).every((a) => (a as { tx: Hex | null }).tx !== null);
  const uploaded = opts.greenfield === false || (detail['greenfield'] as { uploaded: boolean }).uploaded;
  const failed = calls.filter((c) => !c.ok && c.name !== 'gnfd_create_bucket');
  return {
    status: anchoredBoth && uploaded ? 'ok' : 'failed',
    reason: anchoredBoth && uploaded ? null : `not done: ${failed.map((c) => `${c.name}${c.chain ? ` (${c.chain})` : ''}`).join(', ') || 'see calls'}`,
    tx,
    chain: tx ? ctx.chains.bsc.id : null,
    calls,
    detail,
  };
}
