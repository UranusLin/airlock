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
  later try (recorded per call; see `runs/<id>/agent.json`). In run
  `20261221-195149` 3 of 11 calls failed all three tries; in run
  `20261221-214149`, side by side, all 11 answered on the first try (24.5 s
  for the step).
- The server reports some failures as ordinary results whose JSON says
  `"status": "error"` (it never sets `isError`). The agent counts those as
  failed calls (`judgeToolResult` in `packages/agent/box/mcp.ts`).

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
  sponsored. **What is now known** (run `20261221-195149`, the first full run
  with a key, in which the registration was sent but recorded as failed; its
  `CORRECTIONS.md`): the agent address registered as **agent 3326** in
  transaction
  [`0x7ba0292c…7aec`](https://testnet.bscscan.com/tx/0x7ba0292cc0b82e9caa712399295686249952acdf8aad60568b21785f3e7e7aec)
  (block 149830776) and the SDK's second phase, `setAgentURI`, followed in
  [`0xbcd942e3…0e72`](https://testnet.bscscan.com/tx/0xbcd942e34bef2bcb476989a087111d04a065d8aa7fce80a15b29b5a8e1690e72)
  (block 149831067). Neither was sponsored: their gas prices are 1 gwei and
  0.12 gwei, and the agent's balance fell by the registration's full gas
  cost. The SDK did reach the paymaster through the box (two TLS connections
  to `bsc-megafuel-testnet.nodereal.io:443` in that run's flow log); whether
  the paymaster declined or the exchange failed is not recorded, so why the
  SDK paid itself is not known. Whether MegaFuel's testnet policy sponsors
  `register` for some address is still not confirmed.
- `registerAgent` sends `register`, waits for its receipt, then sends
  `setAgentURI` (selector `0x0af28bd3`; the token URI gains the agent id).
  Through the mixnet the `register` transaction was mined about 140 s after
  the call started and the second one about 130 s later (block times; when
  the SDK saw each receipt is not recorded). The SDK call cannot be cancelled: in run
  `20261221-195149` the agent stopped waiting after 180 s, recorded the step
  as failed, and the SDK sent `setAgentURI` while the next step ran. The
  identity step now waits up to 300 s, then keeps waiting up to 60 s more
  while it reads the registry, and decides from the registry
  (`balanceOf`), never by sending again.
- Already registered: the step reads `balanceOf(agent address)` on the
  registry first and, if it is not 0, registers nothing and is `ok`
  ("already registered"). The agent id cannot be found from the address in
  the box: the registry is not enumerable (`supportsInterface(0x780e9d63)` is
  false and `tokenOfOwnerByIndex` reverts), and both Binance seed RPCs answer
  `eth_getLogs` with "limit exceeded" even for a range of two blocks (checked
  2026-12-22 from the host). The SDK's own lookup (`getLocalAgentInfo`) asks
  the 8004scan.io indexer, another host, and reads only its first 100
  agents, so the agent does not use it. Known ids are recorded in
  `packages/agent/box/erc8004-agents.json` (3326 for the address above, found
  from the registry's `Transfer` log through
  `bsc-testnet-rpc.publicnode.com`); the step checks a recorded id with
  `ownerOf` and reads its `tokenURI`.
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
- Upload (evidence step, needs a key; an extra, not what the step requires):
  while `@bnb-chain/mcp` 1.6.0 is pinned it is **not attempted**: the step
  reads `gnfd_get_account_balance` once (without giving the server the key),
  keeps the balance in `detail` and records the upload as not done with the
  packaging reason below. With a version that can upload, the step would go
  on, only with a balance, to `gnfd_create_bucket` and, only if the bucket
  was made (or exists), `gnfd_create_file`. In run `20261221-195149` the
  agent address had no BNB on Greenfield (`account … not found` from
  `gnfd_create_bucket`); run `20261221-214149` read no balance and recorded
  "no balance on Greenfield testnet" (it predates the skip).
- **`gnfd_create_file` cannot work in `@bnb-chain/mcp` 1.6.0.** In that run it
  answered `{"status":"error","message":"Create file operation failed: Error:
  Cannot find module '/home/runner/work/bnbchain-mcp/bnbchain-mcp/node_modules/@bnb-chain/reed-solomon/dist/sub-worker.js'"}`
  21 ms after it was called. What was checked (2026-12-22): the published
  tarball `@bnb-chain/mcp-1.6.0.tgz` from the npm registry, whose sha512 is
  the one `box/tools/package-lock.json` pins, so it is the package the box
  image installs (the image itself was not opened). Its single bundle,
  `dist/index.js`, inlines `@bnb-chain/reed-solomon`'s Node adapter with
  `var __dirname = "/home/runner/work/bnbchain-mcp/bnbchain-mcp/node_modules/@bnb-chain/reed-solomon/dist"`,
  a directory of the machine that built the package. `createFile` first
  computes the file's checksums with `encodeInSubWorker`, which starts a
  `worker_threads` Worker from `path.join(__dirname, "sub-worker.js")`; that
  happens before `createBucket` or any network request, so on any other
  machine the upload fails whatever the account holds. (`@bnb-chain/reed-solomon`
  1.1.4's own tarball does contain `dist/sub-worker.js`; the bundle does not
  look for it there.) The failure comes back as an ordinary tool result,
  without `isError`. Airlock runs the server unmodified, so **the Greenfield
  upload is not done**; the evidence step records it as not done, and the
  agent counts a result whose JSON says `"status": "error"` as a failed call
  (run `20261221-195149` counted this one as ok and recorded
  `uploaded: true`; its `CORRECTIONS.md`).

## Contracts (this repository)

Compiled with forge 1.10.0, solc 0.8.28, EVM `shanghai`, optimizer 200
runs, no metadata hash. Artifacts with ABI and bytecode are committed in
`contracts/artifacts/` (the box has no compiler).

| contract | bytecode SHA-256 | deployed |
| --- | --- | --- |
| `EvidenceAnchor` | `5eae32dd50f20d2b453ab26979e594e362186070ec972dd515f8bb16de035789` | BSC testnet (97) `0xfcf1aa287b0e1b964f4c292554feda435d50c073`, tx `0xb74ca67e6cc6b6b8eedd276c09b57ee6d01549c823d6311dfe6d8ad11a3d281e` (run `20261221-195149`; the routing report's SHA-256 anchored in tx `0xde70d22143d315ad31d5d84b36421033a9f0b1f65ea99e5453986d53a96633df`). Not on opBNB testnet: the agent address has no balance there |
| `AirlockTestToken` | `213d81b34f9d3f059d77e4e896eec7ccf5676df4c5c37d50bb030913cf2cb31f` | BSC testnet (97) `0x06f27dcd5f3d6a17026268569bc89cd94836ff87`, tx `0x92dd6326f0fee2ab769e6b63a6e6bee3bcb6e5343c721e2808f0424966e5dbd4` (run `20261221-191415`) |

With a key and no address recorded, `pay` and `evidence` deploy what they
need first and record the deployment as its own call. A recorded address is
used only if `eth_getCode` finds contract code there (recorded as its own
call, `eth_getCode <contract>`); otherwise the step fails and says so.
`EvidenceAnchor` is permissionless: anyone who has the report can anchor its
hash, so an anchor shows that the hash existed by that block's time, not who
wrote the report.

## What the evidence step requires

The anchor of the routing report's SHA-256 on BSC testnet (97). The anchor
on opBNB testnet (5611) and the Greenfield upload are recorded extras: each
is attempted only when it can be done (the opBNB anchor only when the agent
address has a balance on chain 5611; otherwise skipped with "no balance on
chain 5611", not a failed deployment), each has its own outcome in the
step's `detail`, and the step is `ok` when the chain-97 anchor succeeded,
with a reason that names every extra not done and why (plan, "Rulings after
the first keyed run"). The author cannot bridge to opBNB testnet, so the
opBNB anchor is not expected to be done.

## Patience through the mixnet

Through the mixnet a request takes seconds and connections fail. The safe
operations are given more room; a transaction broadcast is still sent once
and never again. Values (`packages/agent/box/attempts.ts`, `tx.ts`,
`reads.ts`, `subscribe.ts`, `run.ts`), chosen from the `latency.json` of
runs `20261221-151340` and `20261221-195149`:

- In those files the slowest successful mixnet sample took 19.1 s (an MCP
  tool call in `20261221-195149`, whose 99th percentile over all flows was
  16.1 s), so one RPC try keeps its 30 s limit. MCP calls in the agent are
  slower than the sampler's: in `20261221-195149` those that succeeded took
  up to 56.1 s (40.4, 42.7 and 43.0 s for others) and the server's own
  timeout answered at about 41 s, so one MCP try now has 90 s (it had 60 s).
- A failed mixnet sample was followed by a success within 5.5 to 30.5 s
  (streaks of 1 to 3 failures, 12 of 132 samples in `20261221-195149`; none
  in `20261221-151340`). Many of the agent's failed tries in
  `20261221-195149` ended after about 10.6 s (`fetch failed`, Node's own
  10 s connect timeout), so three tries 2 s apart (about 36 s) could all fall
  inside one bad patch, as the chain-id check of `pay` did. Reads and chain-id checks now get 5 tries with pauses
  of 2, 5, 10 and 20 s (37 s of pauses, about one to two minutes in all);
  MCP reads get 4 tries with the same pauses and run side by side (one after
  another they took 13 minutes in that run).
- A broadcast transaction's receipt is polled every 3 s for up to 180 s
  (the polls are reads; the transaction is never sent again).
- The subscription may open sockets for up to 60 s (5 sockets at most)
  before its 60 s window starts at the first block.
- Each step has a time budget after which it starts no new try and no new
  call (a call that would start later records no try and says it was not
  tried): identity 120 s, mcp-reads 150 s, subscribe 120 s (it bounds itself:
  60 s to open, up to 30 s for a first block, 60 s window), pay 120 s;
  evidence, a stage of its own, 300 s. A call cut short says so (`stopped`).
  Not cut by a budget: a try already running (RPC 30 s, MCP 90 s), the
  receipt wait of a transaction already broadcast (180 s), and, after a
  registration was sent, the reads that decide what happened (identity).
- So the agent stage (identity, mcp-reads, subscribe, pay) has 8.5 minutes
  of budgets. Its hard worst case, every running try reaching its limit at
  the deadline and pay's receipt never coming, is about 15.5 minutes
  (identity 150 s, mcp-reads 240 s, subscribe 150 s, pay 390 s), plus up to
  6 minutes once, for an address's first registration. Measured: in run
  `20261221-214149` the agent stage took 2.5 minutes (identity 12.5 s,
  mcp-reads 24.5 s, subscribe 66.9 s, pay 22.8 s; `reproduce.json` and
  `agent.json`), and the evidence stage 1.9 minutes. A whole
  tunnel failure (detected after 61 to 76 s, a request through again about
  30 s after it was lifted, in `20261221-195149`) can still outlast a
  step's tries; every try is recorded and counted either way.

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
