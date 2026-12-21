# Limits

What Airlock does not do, what the network around it can still see, and
what has not been verified. Each item names where the evidence or the detail
is.

## Who still sees what

- **The Nym entry gateway sees this machine's address.** Every tunnel's Nym
  client connects to an entry gateway over the clearnet; that gateway knows
  who connects, not where the traffic goes. Exit's outer interface carries
  only this (Nym gateways, the Nym API, the Nym client's own resolvers;
  `outer-destinations.json` in each run).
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
- **DNS and identities.** Names the box's own resolver is asked (port 53,
  for example by a program that looks a name up before connecting) always
  go through the default tunnel's DNS over HTTPS, whatever identity the
  program uses: a name looked up for an identity is visible to the default
  tunnel's resolver path (its exit and the DoH provider). Names carried in a
  proxy request (CONNECT, or SOCKS5 with a name) are resolved through that
  identity's own tunnel. The transparent listener (programs that ignore
  proxy settings) cannot carry an identity at all; with an identity, the box
  has no default route, so such a program cannot connect.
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
  with a fix in review in [nymtech/nym#7416](https://github.com/nymtech/nym/pull/7416).
  The patch was written independently with the same idea; Airlock did not
  discover the issue. It skips a gap after 2 s, and the skip has a cost (at
  least 10 of 33 skipped frames arrived later). It is to be dropped once a
  nym-sdk release carries the upstream fix.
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

## Keys

- The agent's key (`AIRLOCK_AGENT_PK`) must be a testnet-only key holding
  nothing on any mainnet. It is passed to the box container by name, which
  keeps it off command lines but not out of the container: anyone who can
  run `docker inspect` on the box container, or read the box process
  environment on the host, can read it (`docs/bnb-stack.md`).
- No key has been supplied yet: the signing steps and the signed-transaction
  latency flow have only run against local chains, and no transaction hash
  exists.

## What has been verified where

- **Docker Desktop on macOS only, so far.** Every committed run was made on
  one machine, Docker Desktop on macOS (the containers run in its Linux VM).
  A Linux host (macvlan on a real kernel, bind-mount ownership, direct use
  of the control socket) has not been run; `.github/workflows/ci.yml` has a
  Linux job for the parts that need no mixnet, and it has not run yet either
  (the repository is not on GitHub).
- **One machine, one run each.** The figures are from single runs; sample
  sizes are in each file.
- **MCP hosts** (Claude Code, Cursor): the recipes in `examples/` were
  checked by speaking MCP to the server over stdio through `airlock run`
  (`docs/hosts.md`); the hosts themselves were not launched.
