// Part 4: latency. Each flow is sampled until it has WANT successes, at
// most CAP attempts; a flow that hits the cap is reported with what it has
// and marked incomplete (never silently accepted). Attempts, failures and
// timeouts are published beside the median and p95 of the successes.

export const WANT = 20;
export const CAP = 60;

export type FlowId = 'eth_blockNumber-97' | 'eth_getBalance-5611' | 'mcp-get_latest_block' | 'greenfield-status' | 'signed-tx-97' | 'dns-lookup';

export interface FlowSpec {
  id: FlowId;
  what: string;
  chain: number | string | null;
  /** A key is needed (the signed transaction). */
  needsKey?: boolean;
}

export const FLOWS: readonly FlowSpec[] = [
  { id: 'eth_blockNumber-97', what: 'JSON-RPC eth_blockNumber, BSC testnet (data-seed-prebsc-1-s1.binance.org:8545)', chain: 97 },
  { id: 'eth_getBalance-5611', what: 'JSON-RPC eth_getBalance, opBNB testnet (opbnb-testnet-rpc.bnbchain.org)', chain: 5611 },
  { id: 'mcp-get_latest_block', what: 'BNB Chain MCP server tool call get_latest_block on BSC testnet (stdio; the server makes the RPC request)', chain: 97 },
  {
    id: 'greenfield-status',
    what: 'Greenfield testnet read: full node /status (gnfd-testnet-fullnode-tendermint-us.bnbchain.org)',
    chain: 'greenfield_5600-1',
  },
  { id: 'signed-tx-97', what: 'signed transaction broadcast (eth_sendRawTransaction of a 0-value self-transfer), BSC testnet', chain: 97, needsKey: true },
  { id: 'dns-lookup', what: 'DNS lookup of a fresh random name under bnbchain.org (an NXDOMAIN answer; no cache can answer it)', chain: null },
];

export interface Sample {
  n: number;
  /** Unix seconds (the container's clock). */
  t: number;
  ms: number;
  ok: boolean;
  timeout: boolean;
  error: string | null;
}

export interface PathStats {
  samples: Sample[];
  attempts: number;
  successes: number;
  failures: number;
  timeouts: number;
  median_ms: number | null;
  p95_ms: number | null;
  min_ms: number | null;
  max_ms: number | null;
  /** WANT successes reached. */
  complete: boolean;
  /** Why it is incomplete, if it is. */
  incomplete: string | null;
}

export interface FlowResult {
  id: FlowId;
  what: string;
  chain: number | string | null;
  skipped: string | null;
  mixnet: PathStats | null;
  direct: PathStats | null;
}

/** The median (mean of the two middle values for an even count), rounded. */
export function median(xs: number[]): number | null {
  if (xs.length === 0) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return Math.round(s.length % 2 ? (s[m] as number) : ((s[m - 1] as number) + (s[m] as number)) / 2);
}

/** The 95th percentile, nearest rank. */
export function p95(xs: number[]): number | null {
  if (xs.length === 0) return null;
  const s = [...xs].sort((a, b) => a - b);
  return Math.round(s[Math.max(0, Math.ceil(0.95 * s.length) - 1)] as number);
}

export function stats(samples: Sample[], want = WANT, cap = CAP): PathStats {
  const ok = samples.filter((s) => s.ok).map((s) => s.ms);
  const complete = ok.length >= want;
  return {
    samples,
    attempts: samples.length,
    successes: ok.length,
    failures: samples.filter((s) => !s.ok).length,
    timeouts: samples.filter((s) => s.timeout).length,
    median_ms: median(ok),
    p95_ms: p95(ok),
    min_ms: ok.length ? Math.round(Math.min(...ok)) : null,
    max_ms: ok.length ? Math.round(Math.max(...ok)) : null,
    complete,
    incomplete: complete
      ? null
      : `${ok.length} of ${want} successes in ${samples.length} attempts${samples.length >= cap ? ` (cap of ${cap} attempts reached)` : ''}`,
  };
}

/** Should the sampler go on? */
export const more = (samples: Sample[], want = WANT, cap = CAP): boolean => samples.filter((s) => s.ok).length < want && samples.length < cap;

/** Every flow complete on both paths (skipped flows excepted). */
export function incompleteFlows(flows: FlowResult[]): string[] {
  const out: string[] = [];
  for (const f of flows) {
    if (f.skipped) continue;
    if (!f.mixnet?.complete) out.push(`${f.id} mixnet (${f.mixnet?.incomplete ?? 'no samples'})`);
    if (!f.direct?.complete) out.push(`${f.id} direct (${f.direct?.incomplete ?? 'no samples'})`);
  }
  return out;
}
