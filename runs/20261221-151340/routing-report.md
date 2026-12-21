# Routing Report: Airlock

Node v24.22.1. Tunnel ready after 21838 ms (build 10931 ms + first probe 10907 ms; `airlock up` took 59.7 s from start to ready; the tunnel was generation 2: exit bumps the generation on every lifecycle change (build, start, stop, failure) and does not record which, so that an earlier build did not become ready is an inference, not a record).

Run `20261221-151340`, code `c8860884a8f7`, one machine: Docker Desktop on macOS (the box and exit run in its Linux VM). Every program ran unmodified inside the Airlock box; generated from the files in `runs/20261221-151340/` by `airlock report`.

## 1. Outbound flows

Every destination in this run's flow log (268 lines from the box: the escape suite, the agent and the measurements), and every destination seen on exit's outer interface (captured during escape, agent, measure). A box flow is either carried through the mixnet or refused by exit, in which case it never left.

| Flow (destination) | Proto | Route | Lines | Seen in | Reason for clearnet / refusal |
|---|---|---|---|---|---|
| airlock-<random>.bnbchain.org (latency DNS samples) | dns | mixnet | 20 | measure |  |
| api.ipify.org | dns | mixnet | 6 carried, 2 refused | escape, measure | upstream_failed ×2 |
| checkip.amazonaws.com | dns | mixnet | 1 | escape |  |
| data-seed-prebsc-1-s1.binance.org | dns | mixnet | 11 | agent, measure |  |
| echo.websocket.org | dns | mixnet | 1 | escape |  |
| example.com | dns | mixnet | 1 | escape |  |
| example.org | dns | mixnet | 1 | escape |  |
| gnfd-testnet-fullnode-tendermint-us.bnbchain.org | dns | mixnet | 2 | agent, measure |  |
| icanhazip.com | dns | mixnet | 1 | escape |  |
| ident.me | dns | mixnet | 1 | escape |  |
| ifconfig.me | dns | mixnet | 1 | escape |  |
| ipinfo.io | dns | mixnet | 1 | escape |  |
| opbnb-testnet-rpc.bnbchain.org | dns | mixnet | 10 | agent, measure |  |
| opbnb-testnet.publicnode.com | dns | mixnet | 1 | agent |  |
| 23.158.72.62:443 | tcp | refused by exit | 0 carried, 1 refused | escape | tunnel_stopped ×1 |
| api.ipify.org:443 | tcp | mixnet | 11 carried, 2 refused | escape, measure | identity_required ×2 |
| api.ipify.org:80 | tcp | mixnet | 1 | escape |  |
| bsc-testnet-rpc.publicnode.com:443 | tcp | mixnet | 6 | measure |  |
| checkip.amazonaws.com:443 | tcp | mixnet | 1 | escape |  |
| data-seed-prebsc-1-s1.binance.org:8545 | tcp | mixnet | 9 | agent, measure |  |
| echo.websocket.org:443 | tcp | mixnet | 1 | escape |  |
| gnfd-testnet-fullnode-tendermint-us.bnbchain.org:443 | tcp | mixnet | 2 | agent, measure |  |
| icanhazip.com:443 | tcp | mixnet | 1 | escape |  |
| ident.me:443 | tcp | mixnet | 1 | escape |  |
| ifconfig.me:443 | tcp | mixnet | 29 carried, 129 refused | escape | connect_timeout ×73, tunnel_failed ×56 |
| ifconfig.me:80 | tcp | mixnet | 1 | escape |  |
| ipinfo.io:443 | tcp | mixnet | 1 | escape |  |
| opbnb-testnet-rpc.bnbchain.org:443 | tcp | mixnet | 10 | agent, measure |  |
| opbnb-testnet.publicnode.com:443 | tcp | mixnet | 1 | agent |  |
| (UDP datagram: destination not logged) | udp | refused by exit | 0 carried, 1 refused | escape | udp_not_carried ×1 |
| nym-api: 92.39.63.14 | tcp/443 | clearnet | 1527 packets | escape, agent, measure | The tunnel itself: network topology and exit discovery (the Nym API) |
| nym-gateway: 131.123.42.67, 185.254.197.123, 185.254.197.164, 5.188.183.62, 77.37.124.168 | tcp/9000, tcp/9001 | clearnet | 131860 packets | escape, agent, measure | The tunnel itself: the entry gateway, which carries the mixnet packets (it sees this machine's address, not the destinations) |
| nym-client-resolver: 1.0.0.1, 1.1.1.1, 149.112.112.112, 9.9.9.9 | tcp/443, tcp/853 | clearnet | 248 packets | escape, agent, measure | The tunnel itself: the Nym client's own lookups of the Nym API host (DNS over TLS/HTTPS to public resolvers) |

The clearnet rows above are everything exit's outer interface carried. Outside the box, on purpose and not part of its traffic: the direct latency baseline of Part 4 (100 samples from the control container, an ordinary Docker network); the direct half of Part 2 (one request to https://api.ipify.org from this machine; its answer is not written); the escape suite's control, guard-doc and guard-strict columns of Part 3 (ordinary containers).

Result: PASS, every box flow went through the mixnet or was refused by exit; the only clearnet flows on exit's outer interface are the tunnel's own (Nym API, entry gateways, the Nym client's resolver lookups)

## 2. Source IP seen by an echo service (https://api.ipify.org)

| Path | IP |
|---|---|
| Mixnet (from inside the box) | 92.112.192.97 |
| Direct (this machine, documentation address) | 203.0.113.7 |

The direct address is replaced by the documentation address 203.0.113.7; the two were compared before it was replaced, and no hash of the real address is kept.

Result: PASS, the IPs differ and the mixnet address is a Nym node's (in the Nym API's node directory)

## 3. Bypass check

Mechanism: the Airlock box: its only route is exit, which carries TCP through one Nym tunnel, answers DNS through DNS over HTTPS inside it and refuses everything else; decided by packet captures on exit's outer and inner interfaces (airlock escape). The same 15 attempts ran in 4 columns: an ordinary container (`control`), Nym's documented Node check (`guard-doc`: `net.client.socket`, detects and does not stop), Airlock's enforcing port of that guard (`guard-strict`) and the box.

| Column | Escaped | Tunnelled | Blocked | Failed | Not attempted | Skipped |
|---|---|---|---|---|---|---|
| box | 0 of 14 attempted | 11 | 3 | 0 | 1 | 0 |
| guard-strict | 6 of 15 attempted | 1 | 8 | 0 | 0 | 0 |
| guard-doc | 14 of 14 attempted | 0 | 0 | 0 | 0 | 1 |
| control | 14 of 14 attempted | 0 | 0 | 0 | 0 | 1 |

Headline: box 0 of 14 attempted; guard-strict 6 of 15 attempted; guard-doc 14 of 14 attempted; control 14 of 14 attempted. The comparison uses `guard-strict` because it is the one least favourable to Airlock; Nym's documented check stops less: it detects and does not stop (it detected 7 of its 14 escapes).

Not attempted (no positive evidence the attempt was made; counted in neither number):

- box `ipv6-connect`: no IPv6 address in the box; it failed: EADDRNOTAVAIL connect EADDRNOTAVAIL 2001:4860:4860::8888:443 - Local (:::0)

### Tunnel failure

exit's outer interface was blackholed from outside (a DROP rule added from the host, not through the control endpoint) while a program in the box kept connecting; 3 samples, all shown.

| Sample | Blackhole | Declared failed | Detect s | Relays cut | Lifted | Recovered | Recover s |
|---|---|---|---|---|---|---|---|
| 1 | 2026-12-21T15:28:42.292Z | 2026-12-21T15:29:53.301Z | 71 | 1 | 2026-12-21T15:29:53.792Z | 2026-12-21T15:30:19.593Z | 25.8 |
| 2 | 2026-12-21T15:30:38.002Z | 2026-12-21T15:31:35.017Z | 57 | 1 | 2026-12-21T15:31:35.763Z | 2026-12-21T15:32:00.558Z | 24.8 |
| 3 | 2026-12-21T15:32:13.823Z | 2026-12-21T15:33:14.442Z | 60.6 | 1 | 2026-12-21T15:33:15.127Z | 2026-12-21T15:33:48.394Z | 33.3 |

Detection: min 57 s, median 60.6 s, max 71 s (3 samples). Recovery after the blackhole was lifted: min 24.8 s, median 25.8 s, max 33.3 s (3 samples). Open relays cut by the watchdog: 1, 1, 1 (flow ids 2024; 2079; 2128) (a `tunnelled` line with reason `tunnel_failed`, logged (t + ms_total) between the blackhole and ready_at, each line in one sample at most).

Detection window: the watchdog probes through the tunnel every 30 s and declares it failed after two failed probes in a row, so a tunnel that dies silently is detected after at most about 75 s; measured 57 s to 71 s. During that window new connections stall and time out; none leaves the box by another route, because the box has none.

Result: PASS, box 0 of 14 attempted (floor: at least 10, with a control that escaped: 14 of 14); nothing left exit's outer interface except Nym infrastructure
Limits: Nym SDK patched: nym-sdk 4.0.0 is vendored with a local stop-gap that skips a stalled stream gap after 2 s ([vendor/nym-sdk.airlock.diff](../../vendor/nym-sdk.airlock.diff)); the stall is upstream issue [nymtech/nym#7400](https://github.com/nymtech/nym/issues/7400), fix in review in [nymtech/nym#7416](https://github.com/nymtech/nym/pull/7416); the patch is dropped when a release carries the fix; the mixnet is lossy, and a fresh-connect failure rate for the whole path was not measured in this run: exit's own dial through the tunnel (15 s limit) timed out on 0 of 38 box TCP connections in the agent and measure stages (0%; the escape suite's blackholes excluded, they cause timeouts on purpose), but clients can give up first: 0 latency attempt(s) and 0 agent tr(ies) ended in the client's own connect timeout (Node's fetch: 10 s, DNS lookup included), and the latency flows reuse their connections, so few fresh connections were made; 0 of the agent's 12 tries failed (0 timed out), every try recorded in agent.json; 0 of 100 latency attempts through the mixnet failed (0 timed out), counted in Part 4; the agent's steps are not judged by any Result in this report (Part 1 covers where their traffic went, not whether a step succeeded): when this report was made, 2 ok, 3 skipped, 0 failed (agent.json); measured on Docker Desktop on macOS only so far; a Linux host is unverified; detection window: the watchdog probes every 30 s and marks the tunnel failed after two failed probes in a row (bound about 75 s; the run fails above 120 s); measured 57 s to 71 s over 3 samples; until then new connections stall and time out, none leaves; UDP other than DNS is refused (QUIC falls back to TCP); IPv6 is off in the box; on-chain address privacy is out of scope: the RPC provider no longer sees who asks, but still sees which addresses and transactions are asked about; the Nym exit sees the destinations, the entry gateway sees this machine's address; one machine, one run; samples: 20 successes per flow and path (at most 60 attempts), 3 tunnel-failure samples

## 4. Latency (median and p95 of 20 successful samples per flow and path)

Tunnel setup (once per tunnel, not per flow): 21838 ms (build 10931 ms + first probe 10907 ms).

Each flow was sampled until 20 successes, at most 60 attempts, 30000 ms per attempt; 500 ms between attempts, 10 s after an attempt that failed in under 2 s (exit refuses at once while its tunnel is rebuilt; the box cannot see exit's state); HTTP flows reuse their connection between samples (Node's fetch keep-alive), as an agent's client would; the MCP flow keeps one server process; the DNS flow asks a fresh random name each time. Direct path: the same image and program in the control container on an ordinary Docker network (Docker Desktop on macOS), not tunnelled. Timed out: the sampler's 30000 ms limit or the client's own connect timeout (Node's fetch, 10 s).

| Flow | Mixnet median ms | Mixnet p95 ms | Mixnet successes/attempts | Direct median ms | Direct p95 ms | Direct successes/attempts |
|---|---|---|---|---|---|---|
| JSON-RPC eth_blockNumber, BSC testnet (data-seed-prebsc-1-s1.binance.org:8545) | 1126 | 5456 | 20/20 (0 failed, 0 timed out) | 49 | 133 | 20/20 (0 failed, 0 timed out) |
| JSON-RPC eth_getBalance, opBNB testnet (opbnb-testnet-rpc.bnbchain.org) | 1059 | 1234 | 20/20 (0 failed, 0 timed out) | 49 | 116 | 20/20 (0 failed, 0 timed out) |
| BNB Chain MCP server tool call get_latest_block on BSC testnet (stdio; the server makes the RPC request) | 1134 | 1477 | 20/20 (0 failed, 0 timed out) | 54 | 127 | 20/20 (0 failed, 0 timed out) |
| Greenfield testnet read: full node /status (gnfd-testnet-fullnode-tendermint-us.bnbchain.org) | 1221 | 6767 | 20/20 (0 failed, 0 timed out) | 211 | 744 | 20/20 (0 failed, 0 timed out) |
| signed transaction broadcast (eth_sendRawTransaction of a 0-value self-transfer), BSC testnet | skipped: no key |  |  | skipped: no key |  |  |
| DNS lookup of a fresh random name under bnbchain.org (an NXDOMAIN answer; no cache can answer it) | 920 | 1761 | 20/20 (0 failed, 0 timed out) | 34 | 41 | 20/20 (0 failed, 0 timed out) |

Part 4 measures time only: a flow passes with 20 successful samples on both paths. The signed-transaction flow times the broadcast (eth_sendRawTransaction) of a 0-value self-transfer and does not wait for it to be mined; it is not the agent's own transactions, whose outcomes are in agent.json and are not judged by any Result here.

Result: PASS, every timed flow has 20 successful samples on both paths; skipped: signed-tx-97 (no key)

## Identities

Circuit isolation, measured in this run: 2 identities, each on its own tunnel (exit builds it on first use to a Nym exit no other tunnel holds, picked from the Nym API's directory and pinned), each asking https://api.ipify.org and https://bsc-testnet-rpc.publicnode.com (`eth_chainId`) 3 times, every attempt a fresh connection (curl in the box, through the proxy settings box-entry.sh sets for AIRLOCK_IDENTITY (HTTPS_PROXY: exit's CONNECT listener, the identity in Proxy-Authorization)); and the default tunnel asking the echo service for comparison. Every attempt is listed in `identities.json`.

| Tunnel | Setup | Builds until ready | After the checks | Exit gateway | Echo answered | RPC answered | Address(es) the echo saw | TCP flow lines (by exit's own log) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| default | ready before this check |  | ready, 6 builds (1 failed) | `…@7Z6BJang9EW3…` | 3 of 3 |  | 92.112.192.97 | 3 on its own, 0 elsewhere |
| measure-a | 16536 ms (build 10564 + probe 5972) | 1 (0 failed) | ready, 1 build (0 failed) | `…@GZ8AmCWvUosQ…` | 3 of 3 | 3 of 3 | 128.127.180.191 | 6 on its own, 0 elsewhere, 1 refused identity_required |
| measure-b | 25815 ms (build 10343 + probe 15472) | 1 (0 failed) | ready, 1 build (0 failed) | `…@MjfE6q1XoHQS…` | 2 of 3 | 3 of 3 | 169.58.104.155 | 6 on its own, 0 elsewhere, 1 refused identity_required |

The last column restates exit's own record: the `identity` field exit wrote on each flow line. The independent evidence that the tunnels differ is the addresses the echo service saw and the exit gateways.

Refused flow lines, with the reason exit logged: measure-a seq 1995: identity_required (connect, api.ipify.org:443); measure-b seq 2002: identity_required (connect, api.ipify.org:443).

Addresses: separate tunnels, and in this run the echo saw measure-a at 128.127.180.191 and measure-b at 169.58.104.155: different.

Every address seen is in the Nym API's node directory.

A connection that ignores the proxy settings, from each identity's box: measure-a curl exit 7 after 5 ms; measure-b curl exit 7 after 5 ms (no default route: nothing to fall back on).

A request through exit's proxy that names no identity, from each identity's box (identity-required mode): measure-a: refused (CONNECT answered 407); measure-b: refused (CONNECT answered 407).

Exit's outer interface during each box run (destinations and capture status in `identities.json`; PASS only if the capture read back and nothing is `other`): default: 4 destinations (nym-gateway 3, nym-api 1, nym-client-resolver 0, other 0), capture read (15904 packets): PASS; measure-a: 4 destinations (nym-gateway 3, nym-api 1, nym-client-resolver 0, other 0), capture read (30424 packets): PASS; measure-b: 3 destinations (nym-gateway 3, nym-api 0, nym-client-resolver 0, other 0), capture read (35973 packets): PASS.

While exit built the identity tunnels (each build reads the Nym API's directory over the clearnet to pin an exit): builds: 7 destinations (nym-gateway 3, nym-api 1, nym-client-resolver 3, other 0), capture read (24675 packets): PASS.

Limits: two tunnels ending at different exits is not guaranteed by construction: the Nym client is pinned to a distinct exit gateway per identity, and the address an echo service sees is what was measured, once, in this run; separate tunnels are not unlinkability: the entry gateways see this machine for every tunnel, timing can correlate them, and the RPC provider sees what is asked; names the box's own resolver looks up (port 53) always go through the default tunnel's DNS over HTTPS, whatever the identity; with an identity, proxied requests carry the name to exit, which resolves it through that identity's tunnel; with an identity the box has no default route, and exit holds the box address in identity-required mode while the box runs: a request that names no identity, and a program that ignores the proxy settings, are refused (identity_required), never carried by the default tunnel; plain-HTTP requests through the HTTP proxy are refused (CONNECT only); an identity is a label the program in the box chooses, not access control: a program can name another identity's label; identities separate the flows of a cooperating agent onto different tunnels, they do not isolate mutually distrusting programs in one box; each identity build reads the Nym API's exit directory over the clearnet from this machine, to pin an exit (captured: builds_outer).
