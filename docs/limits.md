# Limits

What Airlock does not do, what the network around it can still see, and
what has not been verified. Each item names where the evidence or the detail
is.

## Who still sees what

- **The Nym entry gateway sees this machine's address.** Every tunnel's Nym
  client connects to an entry gateway over the clearnet; that gateway knows
  who connects, not where the traffic goes. What exit's outer interface
  carried is recorded per capture, not for every run: in a full
  `pnpm reproduce` run, `outer-destinations.json` (the escape suite's box
  column) and `agent.json` (the agent stage), and, from format 2 of
  `identities.json` on, each identities box run and the identity tunnel
  builds; any destination that is not a Nym gateway, a Nym API host or the
  Nym client's own resolvers fails the check. The standalone identities run
  `runs/identities-20261221-142621` kept only a PASS verdict, no
  destination list (its `CORRECTIONS.md`), and the MCP hosts run
  (`runs/hosts-20261221-143043`) captured nothing.
- **The Nym API sees this machine's address,** at every tunnel build (the
  Nym client's topology lookup) and, for each identity build, once more:
  exit reads the API's exit directory itself, over the clearnet, to pin a
  distinct exit (`docs/exit.md`, Identities). That read goes to the hosts
  of nym-network-defaults 4.0.0 `NYM_APIS`: `validator.nymtech.net`,
  `cdn1.media-platform.net`, `nym-frontdoor.global.ssl.fastly.net` and
  `nym-frontdoor.vercel.app`, the last two possibly fronted through
  `fastly-support.global.ssl.fastly.net`, `yelp.global.ssl.fastly.net`,
  `pypi.global.ssl.fastly.net`, `vercel.app` or `vercel.com`, at addresses
  its own resolvers (Quad9, Cloudflare) return or from its static fallback
  table. The classifier knows these hosts and the static addresses as
  `nym-api`; the CDN and hosting names are shared hosting, so an address
  of theirs is identified by address only and listed under Limits.
- **The Nym exit (the IP packet router) sees the destinations.** It opens
  the TCP connections on the box's behalf, so it sees every address and
  port the box reaches, and the plaintext of anything that is not encrypted
  end to end (plain HTTP, for example; the RPCs the agent uses are HTTPS).
- **The RPC provider no longer sees who asks, but still sees what is
  asked**: which addresses, contracts and transactions. A signed transaction
  is public once broadcast.
- **On-chain address privacy is out of scope** (the track's rules). Airlock
  hides the network origin of a request, not the link between an address
  and its activity on chain.
- **Separate identities are separate tunnels, not unlinkability.** Each
  identity gets a tunnel of its own to an exit no other tunnel holds
  (`docs/exit.md`, Identities), but every tunnel's entry gateway sees this
  machine, timing can correlate them, and an RPC provider sees what each
  asks. Whether two identities end at different public addresses is
  measured per run, not guaranteed: the address an echo service sees is
  recorded in `identities.json`.
- **An identity is a label, not access control.** The program in the box
  names the label on each request, and can name another identity's label.
  Identities separate the flows of a cooperating agent onto different
  tunnels; they are not isolation between mutually distrusting programs in
  one box. What is enforced: with `airlock run --identity`, exit puts the
  box address in identity-required mode, so a request that names no
  identity, and any connection that ignores the proxy settings, is refused
  `identity_required` and logged, never carried by the default tunnel; the
  box also has no default route (box-entry.sh exits non-zero if one is
  left). The mode is per address, and every sealed box has the same one;
  it covers the identity box because Docker refuses a second box on that
  address while one runs. If `airlock` is killed before it takes the mode
  back, the next box without an identity is refused until `airlock down`.
- **Identity slots.** At most four identity tunnels. A slot whose tunnel
  never became ready is released when its build fails; live slots last
  until `airlock down`. Labels need no authentication, so a program in the
  box can hold the four live slots with labels of its own until `down`.
  When a slot is released, `airlock run --identity` and `airlock measure`
  ask for the label again on their next poll (every 2 s) until their wait
  runs out, with no growing delay: a build that fails fast (the directory
  unreachable, no free exit) is retried about every 2 s, each try one
  clearnet read of the Nym API's directory. Before slots were released,
  exit's own backoff (5, 15, 60 s) spaced those retries.
- **DNS and identities.** Names the box's own resolver is asked (port 53,
  for example by a program that looks a name up before connecting) always
  go through the default tunnel's DNS over HTTPS, whatever identity the
  program uses, identity-required mode included: a name looked up for an
  identity is visible to the default tunnel's resolver path (its exit and
  the DoH provider). Names carried in a proxy request (CONNECT, or SOCKS5
  with a name) are resolved through that identity's own tunnel.
- **The DNS-over-HTTPS upstreams** (Quad9 unfiltered, then Cloudflare) see
  every name the box looks up, from a Nym exit's address.

## The mixnet

- **Free to use today, not promised.** The Nym client claims free bandwidth
  at its entry gateway ("disabled credentials mode"; see
  `docs/box-networking.md`). Nothing here pays for or guarantees that; if
  the network starts to require credentials, Airlock stops carrying traffic
  (fail closed: nothing falls back to a direct connection).
- **Lossy and slow.** Fresh connections through the mixnet fail some of the
  time, and the latency is about a second per request against tens of
  milliseconds directly (Part 4 of each routing report). Every attempt and
  failure is published beside the medians.
- **Patched Nym SDK, a stop-gap.** Airlock builds against nym-sdk 4.0.0
  with a local patch (`vendor/nym-sdk`, diff in
  `vendor/nym-sdk.airlock.diff`) for a stall in ordered streams that is
  reported upstream as [nymtech/nym#7400](https://github.com/nymtech/nym/issues/7400),
  fixed upstream by [nymtech/nym#7416](https://github.com/nymtech/nym/pull/7416)
  (merged into `develop` on 2026-12-23, not in a crate release yet).
  The patch was written independently with the same idea; Airlock did not
  discover the issue. It skips a gap after 2 s, and the skip has a cost (at
  least 10 of 33 skipped frames arrived later, in the committed diagnosis
  logs `runs/diag-20261221-152824/solo-gapskip/*.log`; counted by
  `scripts/diag-late-frames.py`). It is to be dropped once a nym-sdk
  release carries the upstream fix.
- **A dead tunnel is noticed by probing.** The watchdog fails a tunnel
  after two failed probes in a row (30 s apart, 20 s each): up to about
  75 s in which new connections stall and time out. Nothing leaves during
  that window; it is measured in each run's `failure-timeline.json`.

## What the box carries

- **Testnets only.** BSC testnet (97), opBNB testnet (5611), Greenfield
  testnet. Before anything is signed the agent checks the chain id the RPC
  reports and refuses any other, mainnet 56 and 204 included
  (`docs/bnb-stack.md`).
- **TCP over IPv4 and DNS A queries only.** IPv6 is off in the box and in
  exit; IPv6 destinations are refused. UDP other than DNS is refused and
  logged (QUIC falls back to TCP in the clients we tried). AAAA queries get
  an empty answer.
- **Plain HTTP through the identity proxy is refused** (exit's HTTP proxy
  speaks CONNECT only); it fails rather than leaks.

## The web page

- **Its Content Security Policy allows WebSocket connections to any host
  (`connect-src … wss:`).** The live check's Nym client connects to entry
  gateways named in the topology at run time, and they live under many
  unrelated operators' domains (the committed diagnosis logs alone show
  `nymgateway.com`, `aurorasky.org`, `lunardao.net`, `spectredao.net`,
  `privacymeow.fyi` and more), so no host list or common suffix can be
  written in advance. Everything else is narrow: `default-src 'none'`, no
  `unsafe-inline`, no `data:`; run-file strings are rendered as text.

## Keys

- The agent's key (`AIRLOCK_AGENT_PK`) must be a testnet-only key holding
  nothing on any mainnet. It is passed to the box container by name, which
  keeps it off command lines but not out of the container: anyone who can
  run `docker inspect` on the box container, or read the box process
  environment on the host, can read it (`docs/bnb-stack.md`).
- Three keyed runs so far. `runs/20261221-214149` (a full `pnpm reproduce`):
  all five agent steps `ok` (identity already registered as agent 3326, a
  test-token payment, the report anchored on BSC testnet); the hashes are in
  the README. `runs/20261221-195149`, the first full run with a key: all five
  steps were recorded as failed through a lossy mixnet, but the identity
  registration landed (agent 3326, self-paid) and the evidence step deployed
  `EvidenceAnchor` and anchored that run's report; its `CORRECTIONS.md` says
  which recorded values are wrong. `runs/20261221-191415` (the agent alone,
  `pay` and `evidence`): a token deployment and one transfer; it has
  `agent.json` only, no `flows.jsonl`, so its flow ids cannot be re-checked
  from committed files. The signed-transaction latency flow has been
  measured in runs `20261221-195149` and `20261221-214149`.
- **A keyed run spends tBNB.** Run `20261221-214149` spent 0.000110421 tBNB
  (read from the chain): 40 zero-value self-transfers of the measure
  stage's signed-transaction flow (20 through the mixnet, 20 for the direct
  baseline; 0.0001008 tBNB), the payment and the anchor, at 0.12 gwei. The
  first registration and the two contract deployments are one-time costs,
  already paid (README, "Transactions and contracts").

## The agent's on-chain steps

- **The Greenfield upload is not done, nor attempted.** `@bnb-chain/mcp`
  1.6.0, which Airlock runs unmodified, fails in `gnfd_create_file` before
  any network request: its bundle looks for a `@bnb-chain/reed-solomon` worker file at a
  path from the machine that built the package
  (`/home/runner/work/bnbchain-mcp/…/sub-worker.js`), so the upload fails
  on any other machine, whatever the account holds (checked in the
  published tarball the box lockfile pins, not in the image itself;
  `docs/bnb-stack.md`). The agent address also has no BNB on Greenfield
  testnet. While 1.6.0 is pinned the evidence step does not try the upload
  at all (no bucket is created, the key is not given to the server); it reads
  the balance once and records the upload as a not-done extra with the
  packaging reason. Run `20261221-214149` predates that and recorded "no
  balance on Greenfield testnet".
- **The opBNB testnet anchor is not done.** The agent address has no
  balance on chain 5611 and the author cannot bridge one there. The evidence
  step checks the balance first and records the anchor as a not-done extra
  ("no balance on chain 5611"); what the step requires is the anchor on BSC
  testnet (97).
- **MegaFuel did not sponsor the registration.** The SDK reached the
  paymaster and then paid gas itself; why is not recorded
  (`docs/bnb-stack.md`).
- **An agent run's `result` is a routing verdict.** `agent.json`'s PASS says
  where the agent's traffic went (only through the mixnet or refused by
  exit, every step's flows in the log), not that its steps succeeded; Part 4
  of the routing report is time only. Step outcomes are each step's
  `status` and no Result judges them.
- **The agent id is recorded, not discovered.** The ERC-8004 registry is not
  enumerable and the RPCs the agent uses refuse `eth_getLogs`, so the
  identity step can tell that its address is registered (`balanceOf`) but
  takes the agent id from `packages/agent/box/erc8004-agents.json` and checks
  it with `ownerOf`.
- **Patience has a budget.** Reads are tried up to five times within a
  per-step time budget (8.5 minutes for the agent stage; about 15.5 minutes
  in the hard worst case, `docs/bnb-stack.md`, "Patience"; the stage took
  2.5 minutes in run `20261221-214149`); a tunnel failure
  longer than that still fails the step, with every try recorded. A
  broadcast is never sent twice.
