# Corrections to run 20261221-195149

The first `pnpm reproduce` with a testnet key (agent address
`0xA6F88E3cFa9f44fe9fCB701654BE34166b666EEe`, testnet only). The run's
generated files are committed as the run wrote them and are not edited; this
note says where they are wrong or easy to misread. The on-chain facts below
were read on 2026-12-22 with read-only JSON-RPC calls from the host
(`bsc-testnet-rpc.publicnode.com`, `opbnb-testnet-rpc.bnbchain.org`).

## identity: recorded `failed`, but the registration landed

`agent.json` records the identity step as failed: `registerAgent` timed out
after 180 s, `tx: null`. On chain the registration succeeded.

- **Registration transaction**
  `0x7ba0292cc0b82e9caa712399295686249952acdf8aad60568b21785f3e7e7aec`, BSC
  testnet (97), block 149830776 (2026-12-21T20:16:16Z), from the agent address
  (nonce 2) to the ERC-8004 Identity Registry
  `0x8004A818BFB912233c491871b3d84c89A494BD9e`, status success, 529,608 gas.
  Its `Transfer` event (from the zero address to the agent address) gives the
  **agent id: 3326**. `balanceOf(agent)` is 1 and `ownerOf(3326)` is the agent
  address.
- **A second transaction, after the step had ended**:
  `0xbcd942e34bef2bcb476989a087111d04a065d8aa7fce80a15b29b5a8e1690e72`
  (selector `0x0af28bd3`, the SDK's second phase, `setAgentURI`), nonce 3,
  block 149831067 (2026-12-21T20:18:27Z), status success, 192,412 gas. The
  identity step was recorded as ended at 20:17:00Z. The agent's 180 s timeout
  stopped waiting for the SDK's `registerAgent` but could not cancel it; the
  SDK went on and sent this transaction while `mcp-reads` ran. Its DNS lookups
  of `data-seed-prebsc-2-s2.binance.org` are in `mcp-reads`' `other_flow_ids`
  (flow ids 2558 to 2588).
- **Token URI now**: a registration file with name `airlock-agent`, one
  service `web` at `https://airlock-nym.vercel.app`, and `registrations`
  naming agent id 3326 on `eip155:97:0x8004A818BFB912233c491871b3d84c89A494BD9e`.
- **Gas: self-paid, not sponsored.** The registration's gas price is 1 gwei
  (the agent's balance fell by exactly 529,608 × 1 gwei = 0.000529608 tBNB in
  that block); the `setAgentURI` transaction's is 0.12 gwei. Neither is 0, so
  MegaFuel sponsored neither. The flow log shows that the SDK reached the
  paymaster: two TLS connections to `bsc-megafuel-testnet.nodereal.io:443`
  were carried through the mixnet (flow ids 2503 at 20:14:03Z and 2516 at
  20:14:58Z, the second ended `relay_error`). Why the SDK then paid itself (the
  paymaster declined, or an error) is not recorded anywhere and is not known.
- **How it was found**: `balanceOf` of the agent address on the registry, then
  the registry's `Transfer` logs to that address (`eth_getLogs` on
  `bsc-testnet-rpc.publicnode.com`; the SDK's own RPC refuses `eth_getLogs`).

Fixed after this run: the identity step reads the registry before
registering and does not register an address that already holds an identity,
and after a wait that runs out it keeps waiting for the SDK while it reads the
registry, never sending a second registration
(`packages/agent/box/identity.ts`). Agent id 3326 is recorded for this address
in `packages/agent/box/erc8004-agents.json`.

## evidence: `greenfield.uploaded: true` is wrong

Nothing was uploaded to Greenfield. In the evidence step, `gnfd_create_bucket`
failed (`account 0xA6F8… not found`: the address has no BNB on Greenfield
testnet). `gnfd_create_file` was then called anyway, and its answer was
`{"status":"error","message":"Create file operation failed: Error: Cannot find module '/home/runner/work/bnbchain-mcp/bnbchain-mcp/node_modules/@bnb-chain/reed-solomon/dist/sub-worker.js'"}`.
The agent counted that call as ok, because `@bnb-chain/mcp` 1.6.0 returns
such failures as ordinary results (no `isError`) and the agent only looked
for `isError` or text starting with "Error". So `uploaded` came out true.
Fixed after this run: a result whose JSON says `"status": "error"` is a
failed call everywhere MCP answers are judged, and `create_file` is not called
after the bucket could not be made. The missing module is a packaging problem
of the unmodified `@bnb-chain/mcp` 1.6.0 (`docs/bnb-stack.md`).

## evidence: what was done on chain

- `EvidenceAnchor` deployed on BSC testnet (97) at
  `0xfcf1aa287b0e1b964f4c292554feda435d50c073`, transaction
  `0xb74ca67e6cc6b6b8eedd276c09b57ee6d01549c823d6311dfe6d8ad11a3d281e`
  (block 149835678); the deployed code is the artifact's bytecode.
- The report anchored: transaction
  `0xde70d22143d315ad31d5d84b36421033a9f0b1f65ea99e5453986d53a96633df`
  (block 149835703). `anchoredAt(0xa85a7916…926f3e)` returns 1797886396
  (2026-12-21T20:53:16Z). `0xa85a7916…926f3e` is the SHA-256 of this
  directory's `routing-report.md`, which is therefore kept byte for byte and
  never re-rendered (`scripts/check-rerender.mjs` checks the hash instead).
- The opBNB testnet (5611) deployment failed: the agent address has no balance
  there (still 0 on 2026-12-22). The step is recorded `failed` for that
  reason. Under the ruling made after this run (plan, "Rulings after the first
  keyed run") the chain-97 anchor is what the step requires, the opBNB anchor
  and the Greenfield upload are extras, and the step would be `ok` with both
  extras named as not done. The recorded status is left as it was.

## Other things to read with care

- **`result: "PASS"` in `agent.json` is not about the steps.** It is the
  routing verdict of the agent stage (exit's outer interface carried only Nym
  infrastructure, every flow line was carried or refused, each step that ran
  has matching flow lines). All five steps failed. Runs after this one say so
  in the note and in every printed line.
- **Part 4 of the routing report PASS is about time only.** Its
  signed-transaction flow timed broadcasts of 0-value self-transfers; it says
  nothing about the agent's transactions.
- **`203.0.113.7` in `agent.json`'s `outer_destinations`** (three entries of
  class `nym-client-resolver`) is not this machine's address. The evidence
  re-run is merged into `agent.json`, and the merge scrubbed the whole file
  with the re-run's own address list, which had no resolvers, so the first
  pass's resolver addresses became the placeholder. The routing report was
  written before the merge and lists the resolvers it saw (1.0.0.1, 1.1.1.1,
  149.112.112.112, 9.9.9.9, across the escape and agent stages); which three
  of them were the agent stage's cannot be recovered from the files. Fixed
  after this run: a re-run's output is scrubbed with its own list before the
  merge, and the earlier file is not scrubbed again.
- **The report's "24 of the agent's 34 tries failed"** is the agent stage as
  it stood when the report was made; `agent.json`'s summary (28 of 48) also
  counts the evidence re-run, which came after the report.
- **`airlock agent --redecide`** re-matches the agent stage from
  `flows.jsonl`, which ends at seq 2657; the evidence re-run's lines (seq 2658
  to 2681) are not in it, so the evidence step keeps the match the re-run
  recorded (and the note says so).
