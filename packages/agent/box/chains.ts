// The three testnets the agent may touch, and nothing else. The list is an
// allow list. The guard that counts is in tx.ts (`checkChain`): before
// anything is signed, the chain id the RPC itself reports must be 97 or 5611
// and the one expected. `assertTestnets` at start only checks this file's
// own constants. Hosts are the ones the official tools use by default
// (`@bnb-chain/mcp` 1.6.0 hardcodes its RPC endpoints; see docs/bnb-stack.md).

export interface EvmChain {
  id: number;
  name: string;
  /** The network name the BNB Chain MCP server takes. */
  mcpNetwork: string;
  /** JSON-RPC over HTTPS: the MCP server's own default for this chain. */
  rpc: string;
}

export interface Chains {
  bsc: EvmChain;
  opbnb: EvmChain & { ws: string };
  greenfield: { id: string; name: string; mcpNetwork: string; tendermint: string };
}

export const CHAINS: Chains = {
  bsc: { id: 97, name: 'BSC testnet', mcpNetwork: 'bsc-testnet', rpc: 'https://data-seed-prebsc-1-s1.binance.org:8545' },
  opbnb: {
    id: 5611,
    name: 'opBNB testnet',
    mcpNetwork: 'opbnb-testnet',
    rpc: 'https://opbnb-testnet-rpc.bnbchain.org',
    // The BNB Chain endpoint has no WebSocket (checked 2026-12-21, docs/bnb-stack.md); PublicNode's does.
    ws: 'wss://opbnb-testnet.publicnode.com',
  },
  greenfield: {
    id: 'greenfield_5600-1',
    name: 'Greenfield testnet',
    mcpNetwork: 'testnet',
    tendermint: 'https://gnfd-testnet-fullnode-tendermint-us.bnbchain.org',
  },
};

export const TESTNET_IDS: ReadonlySet<number | string> = new Set([97, 5611, 'greenfield_5600-1']);

export class MainnetRefused extends Error {}

/** Throws unless every id is one of the three testnets. */
export function assertTestnets(ids: ReadonlyArray<number | string>): void {
  const bad = ids.filter((i) => !TESTNET_IDS.has(i));
  if (bad.length > 0) {
    throw new MainnetRefused(
      `refusing to start: chain id ${bad.join(', ')} is not one of the testnets 97, 5611, greenfield_5600-1 (Airlock's agent runs on testnets only)`,
    );
  }
}

export function configuredIds(c: Chains): Array<number | string> {
  return [c.bsc.id, c.opbnb.id, c.greenfield.id];
}
