// The latency sampler and the echo check, run once in the box (mixnet) and
// once in the control container (direct): `node latency.ts '<json spec>'`.
// For each flow it samples until `want` successes or `cap` attempts, each
// attempt with its own timeout; prints `SAMPLE <json>` per attempt,
// `SKIP <json>` for a flow it cannot run, `ECHO <json>` for the source-IP
// check and `META <json>` first. HTTP flows reuse their connection between
// samples (Node's fetch keeps it alive), as an agent's client would; the DNS
// flow asks a fresh random name each time, so no cache answers it.

import { randomBytes } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { fileURLToPath } from 'node:url';

import { CHAINS } from '../../agent/box/chains.ts';
import { childEnv, loadKey } from '../../agent/box/key.ts';
import type { Signer } from '../../agent/box/key.ts';
import { MCP_DEFAULT, McpClient } from '../../agent/box/mcp.ts';
import { clientFor } from '../../agent/box/tx.ts';

export interface Spec {
  flows: string[];
  want: number;
  cap: number;
  timeoutMs: number;
  pauseMs: number;
  /** Pause after an attempt that failed in under 2 s (exit refusing while its tunnel is rebuilt), so the cap is not spent in seconds. */
  fastFailPauseMs?: number;
  /** Echo services to ask, in order (the first that answers is used). */
  echo: string[];
  mcp?: { cmd: string; args: string[] };
  rpc?: { bsc: string; opbnb: string; greenfield: string };
}

export interface SampleOut {
  flow: string;
  n: number;
  t: number;
  ms: number;
  ok: boolean;
  timeout: boolean;
  error: string | null;
}

type Probe = (signal: AbortSignal) => Promise<void>;

async function rpc(url: string, method: string, params: unknown[], signal: AbortSignal): Promise<unknown> {
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal,
  });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const j = (await r.json()) as { result?: unknown; error?: { message?: string } };
  if (j.error || j.result === undefined) throw new Error(`RPC error: ${j.error?.message ?? 'no result'}`);
  return j.result;
}

const IP = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f]*:[0-9a-f:.]+$/i;

/** Asks each echo service up to 3 times; the first IP address answered wins. */
export async function echo(
  services: string[],
  timeoutMs: number,
): Promise<{ service: string | null; ip: string | null; tries: Array<{ service: string; ok: boolean; ms: number; error: string | null }> }> {
  const tries: Array<{ service: string; ok: boolean; ms: number; error: string | null }> = [];
  for (const service of services) {
    for (let i = 0; i < 3; i++) {
      const t0 = performance.now();
      try {
        const r = await fetch(service, { signal: AbortSignal.timeout(timeoutMs) });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const ip = (await r.text()).trim();
        if (!IP.test(ip)) throw new Error('the answer is not an IP address');
        tries.push({ service, ok: true, ms: Math.round(performance.now() - t0), error: null });
        return { service, ip, tries };
      } catch (e) {
        tries.push({ service, ok: false, ms: Math.round(performance.now() - t0), error: e instanceof Error ? e.message : String(e) });
      }
    }
  }
  return { service: null, ip: null, tries };
}

export function probes(spec: Spec, signer: Signer | null, mcp: () => McpClient): { list: Record<string, Probe | string>; close: () => void } {
  const r = spec.rpc ?? { bsc: CHAINS.bsc.rpc, opbnb: CHAINS.opbnb.rpc, greenfield: CHAINS.greenfield.tendermint };
  const resolver = new Resolver({ timeout: spec.timeoutMs, tries: 1 });
  const bsc = clientFor({ ...CHAINS.bsc, rpc: r.bsc });
  let server: McpClient | null = null;
  const list: Record<string, Probe | string> = {
    'eth_blockNumber-97': async (signal) => {
      await rpc(r.bsc, 'eth_blockNumber', [], signal);
    },
    'eth_getBalance-5611': async (signal) => {
      await rpc(r.opbnb, 'eth_getBalance', ['0x4200000000000000000000000000000000000006', 'latest'], signal);
    },
    'mcp-get_latest_block': async (signal) => {
      if (!server) {
        server = mcp();
        await server.initialize(signal);
      }
      const res = await server.callTool('get_latest_block', { network: 'bsc-testnet', includeTransactionHashes: false }, signal);
      if (res.isError) throw new Error(res.text.slice(0, 200));
    },
    'greenfield-status': async (signal) => {
      const res = await fetch(`${r.greenfield}/status`, { signal });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const j = (await res.json()) as { result?: { sync_info?: { latest_block_height?: string } } };
      if (!j.result?.sync_info?.latest_block_height) throw new Error('no block height in the answer');
    },
    'signed-tx-97': signer
      ? async (signal) => {
          // Preparing (nonce, gas price) goes over the same path but is not timed: the sample is the broadcast alone.
          const req = await bsc.prepareTransactionRequest({ account: signer.account, chain: bsc.chain, to: signer.address, value: 0n, type: 'legacy' });
          const signed = await signer.account.signTransaction(req as Parameters<typeof signer.account.signTransaction>[0]);
          if (signal.aborted) throw new Error('aborted');
          const t0 = performance.now();
          await bsc.sendRawTransaction({ serializedTransaction: signed });
          (signal as AbortSignal & { broadcastMs?: number }).broadcastMs = performance.now() - t0;
        }
      : 'no key',
    'dns-lookup': async () => {
      const name = `airlock-${randomBytes(6).toString('hex')}.bnbchain.org`;
      try {
        await resolver.resolve4(name);
      } catch (e) {
        const code = (e as { code?: string }).code;
        // NXDOMAIN / no data is an answer; anything else is a failure.
        if (code !== 'ENOTFOUND' && code !== 'ENODATA') throw e;
      }
    },
  };
  return { list, close: () => server?.close() };
}

export async function sample(flow: string, probe: Probe, spec: Spec, emit: (s: SampleOut) => void): Promise<SampleOut[]> {
  const out: SampleOut[] = [];
  const oks = () => out.filter((s) => s.ok).length;
  while (oks() < spec.want && out.length < spec.cap) {
    const ac = new AbortController();
    const t = Date.now() / 1000;
    const t0 = performance.now();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let s: SampleOut;
    try {
      await Promise.race([
        probe(ac.signal),
        new Promise<never>((_, rej) => {
          timer = setTimeout(() => {
            ac.abort(new Error('timeout'));
            rej(new Error(`timed out after ${spec.timeoutMs} ms`));
          }, spec.timeoutMs);
        }),
      ]);
      const b = (ac.signal as AbortSignal & { broadcastMs?: number }).broadcastMs;
      s = { flow, n: out.length + 1, t, ms: Math.round(b ?? performance.now() - t0), ok: true, timeout: false, error: null };
    } catch (e) {
      const msg = e instanceof Error ? `${e.message}${e.cause instanceof Error ? `: ${e.cause.message}` : ''}` : String(e);
      s = { flow, n: out.length + 1, t, ms: Math.round(performance.now() - t0), ok: false, timeout: /timed out after/.test(msg), error: msg.slice(0, 300) };
    } finally {
      clearTimeout(timer);
    }
    out.push(s);
    emit(s);
    await new Promise((r) => setTimeout(r, !s.ok && s.ms < 2000 ? (spec.fastFailPauseMs ?? spec.pauseMs) : spec.pauseMs));
  }
  return out;
}

async function main(arg: string): Promise<number> {
  const spec = JSON.parse(arg) as Spec;
  const env = process.env as Record<string, string | undefined>;
  const signer = loadKey(env);
  const redact = signer?.redact ?? ((s: string) => s);
  const say = (tag: string, o: unknown) => process.stdout.write(`${tag} ${redact(JSON.stringify(o))}\n`);
  say('META', { node: process.version, mode: env['AIRLOCK_RUN_MODE'] ?? null, key: signer !== null });
  if (spec.echo.length > 0) say('ECHO', await echo(spec.echo, spec.timeoutMs));
  const ps = probes(spec, signer, () => new McpClient(spec.mcp ?? MCP_DEFAULT, childEnv(env)));
  try {
    for (const f of spec.flows) {
      const p = ps.list[f];
      if (p === undefined) say('SKIP', { flow: f, reason: 'unknown flow' });
      else if (typeof p === 'string') say('SKIP', { flow: f, reason: p });
      else await sample(f, p, spec, (s) => say('SAMPLE', s));
    }
  } finally {
    ps.close();
  }
  return 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main(process.argv[2] ?? '{}').then(
    (c) => process.exit(c),
    (e: unknown) => {
      process.stderr.write(`latency: ${e instanceof Error ? e.message : String(e)}\n`);
      process.exit(1);
    },
  );
}
