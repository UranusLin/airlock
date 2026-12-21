# The BNB stack the agent uses: facts checked before coding

Checked on 2026-12-21 (plan, Task 6 Step 1). "Checked" means looked at in
the package as installed in the box image (`box/tools/package-lock.json`) or
asked through the Airlock box; anything that could not be confirmed is
marked, and its step degrades to `skipped` or to a recorded failure.

## Packages (pinned in the box image)

| package | version | what the agent uses |
| --- | --- | --- |
| `@bnb-chain/mcp` | 1.6.0 | started unmodified over stdio; tools `get_chain_info`, `get_latest_block`, `get_native_balance`, `read_contract`, `get_erc8004_agent`, `gnfd_get_all_sps` (reads), `gnfd_create_bucket`, `gnfd_create_file` (evidence upload, key only) |
| `@bnbagent/sdk` | 0.6.2 | `ERC8004Agent` (identity), `EVMWalletProvider` with `persist: false` |
| `viem` | 2.58.14 | signing and broadcasting (pay, evidence anchors), `retryCount: 0` |
| Node.js | 24.22.1 | built-in `WebSocket` for the subscription; runs the agent's TypeScript directly (type stripping) |

## `@bnb-chain/mcp` 1.6.0

- Its RPC endpoints are hardcoded and there is no override (the only
  variables it reads are `PRIVATE_KEY`, `DAPPBAY_API_BASE`, `PORT`,
  `LOG_LEVEL`; plan, Global Constraints). Defaults found in
  `dist/index.js`: BSC testnet `https://data-seed-prebsc-1-s1.binance.org:8545`,
  opBNB testnet `https://opbnb-testnet-rpc.bnbchain.org`, Greenfield testnet
  `https://gnfd-testnet-fullnode-tendermint-us.bnbchain.org` (also present:
  `data-seed-prebsc-1-s1.bnbchain.org:8545`, `greenfield-chain-us.bnbchain.org`).
  So the agent does not override them: the report shows the hosts any user
  of the server reaches.
- `tools/list` (run with `--network none`): 49 tools. `get_native_balance`
  and `get_erc20_balance` declare `privateKey` **required** in 1.6.0. With
  `privateKey: ""` and an `address`, the server reads that address's balance
  (checked: it went on to call `eth_getBalance`). The agent never gives the
  read-only server a key: its child environment has neither
  `AIRLOCK_AGENT_PK` nor `PRIVATE_KEY`.
- Write tools take the key from `PRIVATE_KEY` in the server's environment
  when the argument is empty (the tool descriptions ask for exactly that).
  Only the evidence step's Greenfield upload starts a server with
  `PRIVATE_KEY` set, and only when the owner supplies a key.
- The server bundles its own viem 2.27.2, whose HTTP transport retries on its
  own. Those retries are inside the unmodified server and cannot be turned
  off; they show in the flow log (every connection is a line), not in the
  agent's attempt counts.
- Through the box, 2026-12-21: every read tool answered, some only on a
  later try (recorded per call; see `runs/<id>/agent.json`).

## ERC-8004 identity (BSC testnet)

- `@bnbagent/sdk` 0.6.2 preset `bsc-testnet`: chain 97, RPC
  `https://data-seed-prebsc-2-s2.binance.org:8545`, paymaster
  `https://bsc-megafuel-testnet.nodereal.io` with `usePaymaster: true`,
  Identity Registry `0x8004A818BFB912233c491871b3d84c89A494BD9e`. The MCP
  server uses the same registry address.
- The registry has code on chain 97: through the box, `read_contract` of
  `name()` returned `AgentIdentity` and `get_erc8004_agent 1` returned an
  owner and token URI.
- MegaFuel: the SDK checks `isSponsorable` and pays gas itself when the
  paymaster says no or fails (its own fallback, `LocalExecutor`). The agent
  records which happened from the mined transaction: gas price 0 means
  sponsored. **Not confirmed**: whether the testnet policy sponsors
  `register` for a new address (needs a key). A first lookup of the
  paymaster host through the box failed (DNS upstream timeout, then a
  connect timeout); not retried by hand.
- The SDK's registration file needs at least one `http(s)` endpoint. The
  agent has no public endpoint of its own, so the owner names one
  (`AIRLOCK_AGENT_URL`, e.g. the project page); without it the identity step
  is skipped and says why.
- `EVMWalletProvider` writes an encrypted keystore to `~/.bnbagent/wallets`
  by default. The agent passes `persist: false`, so the key stays in memory.
- Tested against a local chain (anvil, chain id 97) with a stub registry
  (`contracts/test/StubIdentityRegistry.sol`) and a paymaster that refuses:
  the SDK self-paid, the agent recorded `gas: "self-paid"`.

## opBNB testnet

- Chain 5611 at `opbnb-testnet-rpc.bnbchain.org` answered `eth_chainId`
  `0x15eb` through the box.
- WebSocket: `wss://opbnb-testnet-rpc.bnbchain.org` and `…/ws` did not open
  through the box (no WebSocket on that endpoint, as far as could be told).
  `wss://opbnb-testnet.publicnode.com` delivered new heads. The subscription
  step uses PublicNode, and says so.
- `read_contract` target: the OP-stack wrapped-native predeploy
  `0x4200000000000000000000000000000000000006` (`symbol()` = `WBNB`).

## Greenfield testnet

- Chain id `greenfield_5600-1`. The MCP server's `gnfd_get_all_sps` listed
  11 storage providers through the box (after two failed tries).
- Upload (evidence step, needs a key): `gnfd_create_bucket` then
  `gnfd_create_file` through the MCP server. **Not confirmed**: funding. A
  Greenfield account needs BNB on Greenfield (transferred from BSC testnet)
  before it can create a bucket; without that the upload fails and the step
  records it.

## Contracts (this repository)

Compiled with forge 1.10.0, solc 0.8.28, EVM `shanghai`, optimizer 200
runs, no metadata hash. Artifacts with ABI and bytecode are committed in
`contracts/artifacts/` (the box has no compiler).

| contract | bytecode SHA-256 | deployed |
| --- | --- | --- |
| `EvidenceAnchor` | `5eae32dd50f20d2b453ab26979e594e362186070ec972dd515f8bb16de035789` | not yet (the `evidence` step has not run with a key) |
| `AirlockTestToken` | `213d81b34f9d3f059d77e4e896eec7ccf5676df4c5c37d50bb030913cf2cb31f` | BSC testnet (97) `0x06f27dcd5f3d6a17026268569bc89cd94836ff87`, tx `0x92dd6326f0fee2ab769e6b63a6e6bee3bcb6e5343c721e2808f0424966e5dbd4` (run `20261221-191415`) |

With a key and no address recorded, `pay` and `evidence` deploy what they
need first and record the deployment as its own call. A recorded address is
used only if `eth_getCode` finds contract code there (recorded as its own
call, `eth_getCode <contract>`); otherwise the step fails and says so.
`EvidenceAnchor` is permissionless: anyone who has the report can anchor its
hash, so an anchor shows that the hash existed by that block's time, not who
wrote the report.

## Testnets only, and the key

- Before anything is signed, the agent asks the RPC for its chain id
  (`eth_chainId`) and refuses unless it is 97 or 5611 and the one the step
  expects (`packages/agent/box/tx.ts`, `checkChain`; a refusal is not
  retried). Mainnet ids 56 (BSC) and 204 (opBNB) are refused even if the
  configuration asked for them (`chain.test.ts`). Transactions are signed
  with the chain id in them (replay protection). The Greenfield upload goes
  through the MCP server's `testnet` network name and has no chain-id check
  of Airlock's own.
- The key (`AIRLOCK_AGENT_PK`) must be a **testnet-only key** that holds
  nothing on any mainnet. It is passed to the box container by name
  (`-e AIRLOCK_AGENT_PK`), which keeps it off command lines, not out of the
  container: anyone who can run `docker inspect` on the box container, or
  read the box process environment on the host (`/proc/<pid>/environ` of
  the agent process, which keeps its original environment after the agent
  deletes the variable from `process.env`), can read it. Removing it from
  `process.env` stops child processes from inheriting it; during `evidence`
  it is handed to the MCP server as `PRIVATE_KEY` on purpose.
