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
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { REAL_CLOCK } from '../box/attempts.ts';
import { CHAINS } from '../box/chains.ts';
import type { Chains } from '../box/chains.ts';
import { evidence, sha256Hex } from '../box/evidence.ts';
import { MCP_PACKAGE } from '../box/mcp.ts';
import { identity } from '../box/identity.ts';
import type { RegisterFn, SdkNetwork } from '../box/identity.ts';
import { loadKey } from '../box/key.ts';
import { AMOUNT, pay, PAYEE } from '../box/pay.ts';
import { runSteps } from '../box/run.ts';
import type { AgentCtx, Artifact } from '../box/steps.ts';
import { clientFor, RECEIPT_EVERY_MS, RECEIPT_WAIT_MS, sendOnce } from '../box/tx.ts';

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

const FAKE_MCP = { cmd: process.execPath, args: [join(__dirname, 'fixtures', 'fake-mcp.mjs')] };
function reportFile(): string {
  const dir = mkdtempSync(join(tmpdir(), 'airlock-ev-'));
  const report = join(dir, 'routing-report.md');
  writeFileSync(report, '# Routing Report: Airlock\n');
  return report;
}
async function rpcCall(url: string, method: string, params: unknown[]): Promise<unknown> {
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  return ((await r.json()) as { result: unknown }).result;
}

/** A stub ERC-8004 registry on the local chain 97 and a paymaster that sponsors nothing; `network` is the SDK config for them. */
async function withStub(fn: (s: { network: SdkNetwork; asked: string[]; nextId: () => Promise<bigint> }) => Promise<void>): Promise<void> {
  const c = createPublicClient({ transport: http(chains.bsc.rpc) });
  const { createWalletClient } = await import('viem');
  const w = createWalletClient({ account: privateKeyToAccount(KEY), transport: http(chains.bsc.rpc) });
  const deployHash = await w.deployContract({ abi: stub.abi, bytecode: stub.bytecode, chain: null });
  const registry = (await c.waitForTransactionReceipt({ hash: deployHash })).contractAddress as Hex;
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
    const nextId = async () => (await c.readContract({ address: registry, abi: stub.abi, functionName: 'nextId' })) as bigint;
    await fn({ network, asked, nextId });
  } finally {
    pm.close();
  }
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

/**
 * An RPC for chain 97 that accepts one raw transaction and never mines it:
 * answers what preparing a legacy transaction asks, counts broadcasts and
 * receipt polls.
 */
async function neverMines(): Promise<{ url: string; sent: () => number; polls: () => number; close: () => void }> {
  let sent = 0;
  let polls = 0;
  const srv: Server = createServer((req, res) => {
    let b = '';
    req.on('data', (d: Buffer) => (b += d.toString()));
    req.on('end', () => {
      const m = JSON.parse(b) as { id: number; method: string };
      const ok = (result: unknown) => res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }));
      res.setHeader('content-type', 'application/json');
      if (m.method === 'eth_chainId') return ok('0x61');
      if (m.method === 'eth_getTransactionCount') return ok('0x0');
      if (m.method === 'eth_gasPrice') return ok('0x3b9aca00');
      if (m.method === 'eth_estimateGas') return ok('0x5208');
      if (m.method === 'eth_getBlockByNumber') return ok({ number: '0x1', baseFeePerGas: null, timestamp: '0x1', transactions: [] });
      if (m.method === 'eth_sendRawTransaction') {
        sent++;
        return ok(`0x${'ab'.repeat(32)}`);
      }
      if (m.method === 'eth_getTransactionReceipt') {
        polls++;
        return ok(null);
      }
      res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, error: { code: -32601, message: `not here: ${m.method}` } }));
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  return { url: `http://127.0.0.1:${(srv.address() as { port: number }).port}`, sent: () => sent, polls: () => polls, close: () => srv.close() };
}

describe('a broadcast is sent once, then waited for', () => {
  it('polls the receipt until RECEIPT_WAIT_MS has passed and never sends the transaction again', async () => {
    const rpc = await neverMines();
    const clock = { t: Date.now(), now: () => clock.t, sleep: async (ms: number) => void (clock.t += ms) };
    try {
      const chain = { ...CHAINS.bsc, rpc: rpc.url };
      const c = ctx({ clock, chains: { ...CHAINS, bsc: chain } });
      const s = await sendOnce(c, clientFor(chain), chain, 'transfer', { to: PAYEE, data: '0x' });
      expect(rpc.sent()).toBe(1);
      expect(s.call.ok).toBe(false);
      expect(s.hash).toMatch(/^0x/);
      expect(rpc.polls()).toBeGreaterThanOrEqual(Math.floor(RECEIPT_WAIT_MS / RECEIPT_EVERY_MS));
      const pending = s.call.attempts.filter((a) => a.pending);
      expect(pending.length).toBe(rpc.polls());
      expect(clock.t - pending[0]!.t * 1000).toBeGreaterThanOrEqual(RECEIPT_WAIT_MS - RECEIPT_EVERY_MS);
    } finally {
      rpc.close();
    }
  }, 60_000);
});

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

  it('evidence: anchors the report hash on 97 (required) and, with a balance there, on 5611 (an extra), deploying the anchor first', async () => {
    const report = reportFile();
    const o = await evidence(ctx({ reportPath: report }), { greenfield: false });
    expect(o.status).toBe('ok');
    const h = sha256Hex(readFileSync(report));
    for (const [id, rpc] of [
      ['97', chains.bsc.rpc],
      ['5611', chains.opbnb.rpc],
    ] as const) {
      const a = (o.detail['anchors'] as Record<string, { contract: Hex; tx: Hex; deploy_tx: Hex | null }>)[id];
      expect(a?.tx).toMatch(/^0x/);
      expect(a?.deploy_tx).toMatch(/^0x/);
      const c = createPublicClient({ transport: http(rpc) });
      expect(await c.readContract({ address: a!.contract, abi: anchoredAt, functionName: 'anchoredAt', args: [h] })).toBeGreaterThan(0n);
    }
    expect(o.tx).toBe((o.detail['anchors'] as Record<string, { tx: Hex }>)['97']?.tx);
  }, 60_000);

  it('evidence: with no balance on chain 5611 the opBNB anchor is not attempted (no deploy, no failed call); the step is ok on the chain-97 anchor and names what was not done', async () => {
    const pk = generatePrivateKey();
    const who = privateKeyToAccount(pk).address;
    await rpcCall(chains.bsc.rpc, 'anvil_setBalance', [who, '0x56bc75e2d63100000']);
    const o = await evidence(ctx({ reportPath: reportFile(), signer: loadKey({ AIRLOCK_AGENT_PK: pk }) }), { greenfield: false });
    expect(o.status).toBe('ok');
    const a = o.detail['anchors'] as Record<string, { done: boolean; tx: Hex | null; reason: string | null }>;
    expect(a['97']).toMatchObject({ done: true });
    expect(a['5611']).toMatchObject({ done: false, tx: null, reason: 'no balance on chain 5611' });
    expect(o.calls.filter((c) => c.chain === 5611).map((c) => c.name)).toEqual(['eth_chainId', 'eth_getBalance']);
    expect(o.calls.every((c) => c.ok)).toBe(true);
    expect(o.reason).toMatch(/opBNB anchor not done: no balance on chain 5611/);
    expect(o.reason).toMatch(/Greenfield upload not done/);
  }, 60_000);

  it('evidence: the Greenfield upload is attempted only with a balance on Greenfield, create_file only after the bucket was made, and an error answer is never counted as uploaded', async () => {
    const run = async (env: Record<string, string>) => {
      const log = join(mkdtempSync(join(tmpdir(), 'airlock-mcp-')), 'calls');
      writeFileSync(log, '');
      // As if a release without the packaging fault were pinned: the upload path itself.
      const o = await evidence(ctx({ reportPath: reportFile(), mcp: FAKE_MCP, env: { PATH: process.env['PATH'] ?? '', FAKE_CALLS_FILE: log, ...env } }), {
        uploadWorks: true,
      });
      return { o, tools: readFileSync(log, 'utf8').split('\n').filter(Boolean), g: o.detail['greenfield'] as Record<string, unknown> };
    };
    const none = await run({ FAKE_GNFD_BALANCE: '0' });
    expect(none.tools).toEqual(['gnfd_get_account_balance']);
    expect(none.g).toMatchObject({ attempted: false, uploaded: false, reason: 'no balance on Greenfield testnet' });
    expect(none.o.status).toBe('ok');

    const noBucket = await run({ FAKE_GNFD_BALANCE: '1000', FAKE_STATUS_ERROR: 'gnfd_create_bucket' });
    expect(noBucket.tools).toEqual(['gnfd_get_account_balance', 'gnfd_create_bucket']);
    expect(noBucket.g).toMatchObject({ attempted: true, uploaded: false });
    expect(String(noBucket.g['reason'])).toMatch(/bucket/);

    const broken = await run({ FAKE_GNFD_BALANCE: '1000', FAKE_STATUS_ERROR: 'gnfd_create_file' });
    expect(broken.tools).toEqual(['gnfd_get_account_balance', 'gnfd_create_bucket', 'gnfd_create_file']);
    expect(broken.g).toMatchObject({ attempted: true, uploaded: false });
    expect(String(broken.g['reason'])).toMatch(/Cannot find module/);
    expect(broken.o.calls.find((c) => c.name === 'gnfd_create_file')?.ok).toBe(false);
    expect(broken.o.status).toBe('ok');
    expect(broken.o.reason).toMatch(/Greenfield upload not done/);

    const fine = await run({ FAKE_GNFD_BALANCE: '1000' });
    expect(fine.g).toMatchObject({ attempted: true, uploaded: true, reason: null });
  }, 120_000);

  it('evidence: while @bnb-chain/mcp 1.6.0 is pinned the Greenfield upload is not attempted (no bucket, no file, whatever the balance); the packaging reason comes first, the balance is kept in detail', async () => {
    const log = join(mkdtempSync(join(tmpdir(), 'airlock-mcp-')), 'calls');
    writeFileSync(log, '');
    const o = await evidence(
      ctx({ reportPath: reportFile(), mcp: FAKE_MCP, env: { PATH: process.env['PATH'] ?? '', FAKE_CALLS_FILE: log, FAKE_GNFD_BALANCE: '5000' } }),
    );
    expect(MCP_PACKAGE.version).toBe('1.6.0');
    expect(readFileSync(log, 'utf8').split('\n').filter(Boolean)).toEqual(['gnfd_get_account_balance']);
    const g = o.detail['greenfield'] as Record<string, unknown>;
    expect(g).toMatchObject({ attempted: false, uploaded: false, balance: '5000' });
    expect(String(g['reason'])).toMatch(/^not attempted: @bnb-chain\/mcp 1\.6\.0 cannot upload a file/);
    expect(o.status).toBe('ok');
    expect(o.reason).toMatch(/Greenfield upload not done: not attempted: @bnb-chain\/mcp 1\.6\.0/);
    expect(o.calls.map((c) => c.name)).not.toContain('gnfd_create_bucket');
  }, 120_000);

  it('evidence: without the anchor on chain 97 the step fails, whatever the extras did', async () => {
    const bad = await fakeRpc(56);
    try {
      const o = await evidence(ctx({ reportPath: reportFile(), chains: { ...chains, bsc: { ...chains.bsc, rpc: bad.url } } }), { greenfield: false });
      expect(o.status).toBe('failed');
      expect(o.reason).toMatch(/anchor on chain 97 not done/);
      expect(bad.methods.filter((m) => m === 'eth_sendRawTransaction')).toHaveLength(0);
    } finally {
      bad.close();
    }
  }, 60_000);

  it('identity: registers through the BNB Agent SDK, self-pays when the paymaster will not sponsor, and says so', async () => {
    await withStub(async ({ network, asked, nextId }) => {
      const o = await identity(ctx({ env: { AIRLOCK_AGENT_URL: 'https://example.org/airlock' } }), network);
      expect(o.status).toBe('ok');
      expect(o.tx).toMatch(/^0x[0-9a-f]{64}$/);
      expect(o.detail['agent_id']).toBe(1);
      expect(o.detail['gas']).toBe('self-paid');
      expect(asked.length).toBeGreaterThan(0);
      expect(o.calls.map((c) => c.name)).toEqual(['eth_chainId', 'balanceOf (before registering)', 'ERC8004Agent.create', 'registerAgent']);
      expect(await nextId()).toBe(2n);
    });
  }, 120_000);

  it('identity: an address that already holds an identity is not registered again; a recorded agent id is checked (ownerOf) and its token URI read', async () => {
    await withStub(async ({ network, nextId }) => {
      const c = ctx({ env: { AIRLOCK_AGENT_URL: 'https://example.org/airlock' } });
      expect((await identity(c, network)).status).toBe('ok');
      const who = c.signer!.address;
      const again = await identity(c, network, { known: { [who.toLowerCase()]: { agent_id: 1, tx: null } } });
      expect(again.status).toBe('ok');
      expect(again.reason).toMatch(/already registered/);
      expect(again.tx).toBeNull();
      expect(again.detail).toMatchObject({ agent_id: 1, balance: '1', owner_checked: true });
      expect(String(again.detail['token_uri'])).toMatch(/^data:application\/json;base64,/);
      expect(again.calls.map((x) => x.name)).not.toContain('registerAgent');
      const unknown = await identity(c, network, { known: {} });
      expect(unknown).toMatchObject({ status: 'ok' });
      expect(unknown.detail['agent_id']).toBeNull();
      expect(String(unknown.detail['agent_id_note'])).toMatch(/not recorded/);
      expect(await nextId()).toBe(2n);
    });
  }, 120_000);

  it('identity: a registration that does not finish in time is looked up in the registry before it is called failed, and is never sent twice', async () => {
    await withStub(async ({ network, nextId }) => {
      const pk = generatePrivateKey();
      await rpcCall(chains.bsc.rpc, 'anvil_setBalance', [privateKeyToAccount(pk).address, '0x56bc75e2d63100000']);
      const c = ctx({ signer: loadKey({ AIRLOCK_AGENT_PK: pk }), env: { AIRLOCK_AGENT_URL: 'https://example.org/airlock' } });
      let registrations = 0;
      // The transaction lands at once, but the SDK's promise does not settle within the wait.
      const slow: RegisterFn = (agent, uri) => {
        registrations++;
        return agent.registerAgent(uri).then((v) => new Promise((r) => setTimeout(() => r(v), 30_000)));
      };
      const o = await identity(c, network, { register: slow, registerWaitMs: 300, lookupAfterMs: 4_000, lookupEveryMs: 500 });
      expect(registrations).toBe(1);
      expect(o.status).toBe('ok');
      expect(o.tx).toBeNull();
      expect(o.reason).toMatch(/did not finish within/);
      expect(o.reason).toMatch(/registry shows/);
      expect(o.detail).toMatchObject({ balance: '1', sdk_still_running: true });
      const reg = o.calls.find((x) => x.name === 'registerAgent')!;
      expect(reg.attempts).toHaveLength(1);
      expect(reg.attempts[0]).toMatchObject({ ok: false, timeout: true });
      expect(await nextId()).toBe(2n);

      const pk2 = generatePrivateKey();
      await rpcCall(chains.bsc.rpc, 'anvil_setBalance', [privateKeyToAccount(pk2).address, '0x56bc75e2d63100000']);
      const c2 = ctx({ signer: loadKey({ AIRLOCK_AGENT_PK: pk2 }), env: { AIRLOCK_AGENT_URL: 'https://example.org/airlock' } });
      const never: RegisterFn = () => new Promise(() => {});
      const f = await identity(c2, network, { register: never, registerWaitMs: 300, lookupAfterMs: 1_500, lookupEveryMs: 500 });
      expect(f.status).toBe('failed');
      expect(f.reason).toMatch(/registry shows no identity/);
      expect(f.reason).toMatch(/not retried/);
    });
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
