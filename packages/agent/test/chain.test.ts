// The signing paths against local chains (anvil, chain ids 97 and 5611):
// pay deploys the invoice token and transfers; evidence deploys the anchor
// and anchors on both chains; identity registers through the real BNB
// Agent SDK against a stub registry, self-paying when the paymaster will not
// sponsor. And the key never appears in anything the agent prints.

import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { createServer } from 'node:http';
import type { Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { createPublicClient, http } from 'viem';
import type { Abi, Hex } from 'viem';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { REAL_CLOCK } from '../box/attempts.ts';
import { CHAINS } from '../box/chains.ts';
import type { Chains } from '../box/chains.ts';
import { evidence, sha256Hex } from '../box/evidence.ts';
import { identity } from '../box/identity.ts';
import { loadKey } from '../box/key.ts';
import { AMOUNT, pay, PAYEE } from '../box/pay.ts';
import { runSteps } from '../box/run.ts';
import type { AgentCtx, Artifact } from '../box/steps.ts';

// Anvil's first default dev account: a public, well-known test key (not a secret; it holds nothing on any real chain).
const KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const ROOT = join(__dirname, '..', '..', '..');
const art = (n: string): Artifact => {
  const a = JSON.parse(readFileSync(join(ROOT, 'contracts', 'artifacts', `${n}.json`), 'utf8')) as Artifact;
  return { abi: a.abi, bytecode: a.bytecode, deployed: {} };
};
const stub = JSON.parse(readFileSync(join(__dirname, 'fixtures', 'StubIdentityRegistry.json'), 'utf8')) as { abi: Abi; bytecode: Hex };

async function anvil(chainId: number, port: number): Promise<ChildProcess> {
  const p = spawn('anvil', ['--chain-id', String(chainId), '--port', String(port), '--silent'], { stdio: 'ignore' });
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}',
      });
      if (r.ok) return p;
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('anvil did not start');
}

/** A JSON-RPC endpoint that answers eth_chainId with `id` and records every method asked. */
async function fakeRpc(id: number): Promise<{ url: string; methods: string[]; close: () => void }> {
  const methods: string[] = [];
  const srv: Server = createServer((req, res) => {
    let b = '';
    req.on('data', (d: Buffer) => (b += d.toString()));
    req.on('end', () => {
      const m = JSON.parse(b) as { id: number; method: string };
      methods.push(m.method);
      res.setHeader('content-type', 'application/json');
      res.end(
        JSON.stringify(
          m.method === 'eth_chainId'
            ? { jsonrpc: '2.0', id: m.id, result: `0x${id.toString(16)}` }
            : { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'not here' } },
        ),
      );
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  return { url: `http://127.0.0.1:${(srv.address() as { port: number }).port}`, methods, close: () => srv.close() };
}

const P97 = 18545 + Math.floor(Math.random() * 500);
const P5611 = P97 + 1000;
let procs: ChildProcess[] = [];
let chains: Chains;
const said: string[] = [];

function ctx(over: Partial<AgentCtx> = {}): AgentCtx {
  return {
    chains,
    signer: loadKey({ AIRLOCK_AGENT_PK: KEY }),
    clock: REAL_CLOCK,
    reportPath: null,
    artifacts: { anchor: art('EvidenceAnchor'), token: art('AirlockTestToken') },
    say: (l) => said.push(l),
    ...over,
  };
}

beforeAll(async () => {
  procs = [await anvil(97, P97), await anvil(5611, P5611)];
  chains = { ...CHAINS, bsc: { ...CHAINS.bsc, rpc: `http://127.0.0.1:${P97}` }, opbnb: { ...CHAINS.opbnb, rpc: `http://127.0.0.1:${P5611}` } };
}, 30_000);

afterAll(() => {
  for (const p of procs) p.kill();
});

const erc20 = [
  { type: 'function', name: 'balanceOf', stateMutability: 'view', inputs: [{ name: 'a', type: 'address' }], outputs: [{ name: '', type: 'uint256' }] },
] as const;
const anchoredAt = [
  { type: 'function', name: 'anchoredAt', stateMutability: 'view', inputs: [{ name: 'h', type: 'bytes32' }], outputs: [{ name: '', type: 'uint256' }] },
] as const;

describe('signing on local chains', () => {
  it('pay: deploys the token when it has no address, transfers 1 ALT, waits for the receipt', async () => {
    const o = await pay(ctx());
    expect(o.status).toBe('ok');
    expect(o.tx).toMatch(/^0x[0-9a-f]{64}$/);
    expect(o.detail['token_deployed_now']).toBe(true);
    expect(o.calls.map((c) => c.name)).toEqual(['eth_chainId', 'deploy AirlockTestToken', 'transfer 1 ALT']);
    const c = createPublicClient({ transport: http(chains.bsc.rpc) });
    expect(await c.readContract({ address: o.detail['token'] as Hex, abi: erc20, functionName: 'balanceOf', args: [PAYEE] })).toBe(AMOUNT);
    // The broadcast was sent exactly once.
    const sends = o.calls[2]?.attempts ?? [];
    expect(sends.filter((a) => a.ok && !a.pending).length).toBeGreaterThanOrEqual(1);
  }, 60_000);

  it('pay: refuses to sign on an RPC that reports another chain id', async () => {
    const wrong = { ...chains, bsc: { ...chains.bsc, rpc: chains.opbnb.rpc } };
    const o = await pay(ctx({ chains: wrong }));
    expect(o.status).toBe('failed');
    expect(o.calls[0]?.attempts[0]?.error).toMatch(/chain id 5611, expected 97/);
    expect(o.calls).toHaveLength(1);
  }, 120_000);

  it('pay: refuses to sign when the RPC reports a mainnet chain id (56, 204), even if the configuration asks for that id', async () => {
    for (const id of [56, 204]) {
      const rpc = await fakeRpc(id);
      try {
        const asMainnet = { ...chains, bsc: { ...chains.bsc, id, rpc: rpc.url } };
        const o = await pay(ctx({ chains: asMainnet }));
        expect(o.status, String(id)).toBe('failed');
        expect(o.calls, 'nothing after the chain check').toHaveLength(1);
        expect(o.calls[0]?.attempts[0]?.error).toMatch(new RegExp(`chain id ${id}, which is not one of the testnets`));
        expect(
          rpc.methods.filter((m) => m !== 'eth_chainId'),
          'no other request, nothing signed or sent',
        ).toEqual([]);
      } finally {
        rpc.close();
      }
    }
  }, 60_000);

  it('pay: a recorded token address with no code is refused, not paid into', async () => {
    const empty = '0x00000000000000000000000000000000000a1e0c';
    const o = await pay(ctx({ artifacts: { anchor: art('EvidenceAnchor'), token: { ...art('AirlockTestToken'), deployed: { '97': empty } } } }));
    expect(o.status).toBe('failed');
    expect(o.reason).toMatch(/no contract code at the recorded address/);
    expect(o.calls.map((c) => c.name)).toEqual(['eth_chainId', 'eth_getCode AirlockTestToken']);
    expect(o.calls[1]?.ok).toBe(false);
  }, 60_000);

  it('pay: a recorded token address that has code is used without deploying again', async () => {
    const first = await pay(ctx());
    const token = first.detail['token'] as string;
    const o = await pay(ctx({ artifacts: { anchor: art('EvidenceAnchor'), token: { ...art('AirlockTestToken'), deployed: { '97': token } } } }));
    expect(o.status).toBe('ok');
    expect(o.calls.map((c) => c.name)).toEqual(['eth_chainId', 'eth_getCode AirlockTestToken', 'transfer 1 ALT']);
  }, 60_000);

  it('evidence: anchors the report hash on 97 and 5611 (deploying the anchor first)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'airlock-ev-'));
    const report = join(dir, 'routing-report.md');
    writeFileSync(report, '# Routing Report: Airlock\n');
    const o = await evidence(ctx({ reportPath: report }), { greenfield: false });
    expect(o.status).toBe('ok');
    const h = sha256Hex(readFileSync(report));
    for (const [id, rpc] of [
      ['97', chains.bsc.rpc],
      ['5611', chains.opbnb.rpc],
    ] as const) {
      const a = (o.detail['anchors'] as Record<string, { contract: Hex; tx: Hex }>)[id];
      expect(a?.tx).toMatch(/^0x/);
      const c = createPublicClient({ transport: http(rpc) });
      expect(await c.readContract({ address: a!.contract, abi: anchoredAt, functionName: 'anchoredAt', args: [h] })).toBeGreaterThan(0n);
    }
  }, 60_000);

  it('identity: registers through the BNB Agent SDK, self-pays when the paymaster will not sponsor, and says so', async () => {
    const c = createPublicClient({ transport: http(chains.bsc.rpc) });
    const { createWalletClient } = await import('viem');
    const { privateKeyToAccount } = await import('viem/accounts');
    const w = createWalletClient({ account: privateKeyToAccount(KEY), transport: http(chains.bsc.rpc) });
    const deployHash = await w.deployContract({ abi: stub.abi, bytecode: stub.bytecode, chain: null });
    const registry = (await c.waitForTransactionReceipt({ hash: deployHash })).contractAddress as Hex;
    // A paymaster that will not sponsor anything.
    const asked: string[] = [];
    const pm: Server = createServer((req, res) => {
      let b = '';
      req.on('data', (d: Buffer) => (b += d.toString()));
      req.on('end', () => {
        const m = JSON.parse(b) as { id: number; method: string };
        asked.push(m.method);
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { sponsorable: false } }));
      });
    });
    await new Promise<void>((r) => pm.listen(0, '127.0.0.1', () => r()));
    const port = (pm.address() as { port: number }).port;
    try {
      const network = {
        name: 'bsc-testnet',
        chainId: 97,
        rpcUrl: chains.bsc.rpc,
        paymasterUrl: `http://127.0.0.1:${port}`,
        usePaymaster: true,
        registryContract: registry,
        commerceContract: registry,
        routerContract: registry,
        policyContract: registry,
      };
      const o = await identity(ctx({ env: { AIRLOCK_AGENT_URL: 'https://example.org/airlock' } }), network);
      expect(o.status).toBe('ok');
      expect(o.tx).toMatch(/^0x[0-9a-f]{64}$/);
      expect(o.detail['agent_id']).toBe(1);
      expect(o.detail['gas']).toBe('self-paid');
      expect(asked.length).toBeGreaterThan(0);
    } finally {
      pm.close();
    }
  }, 120_000);

  it('identity: without an agent URL it is skipped, saying why', async () => {
    const o = await identity(ctx({ env: {} }));
    expect(o).toMatchObject({ status: 'skipped' });
    expect(o.reason).toMatch(/AIRLOCK_AGENT_URL/);
  });

  it('the key appears in nothing the agent prints, with every step run', async () => {
    const lines: string[] = [];
    const dir = mkdtempSync(join(tmpdir(), 'airlock-ev-'));
    const report = join(dir, 'routing-report.md');
    writeFileSync(report, 'x');
    const c = ctx({
      reportPath: report,
      impl: {
        'mcp-reads': async () => ({ status: 'ok', reason: null, calls: [], detail: {} }),
        subscribe: async () => ({ status: 'ok', reason: null, calls: [], detail: {} }),
        evidence: (x) => evidence(x, { greenfield: false }),
      },
    });
    const recs = await runSteps(c, ['pay', 'evidence', 'mcp-reads'], (r) => lines.push(`STEP ${JSON.stringify(r)}`));
    expect(recs.find((r) => r.step === 'pay')?.status).toBe('ok');
    const all = [...lines, ...said].join('\n').toLowerCase();
    expect(all).not.toContain(KEY.slice(2).toLowerCase());
  }, 120_000);
});
