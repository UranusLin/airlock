# Routing Report: Airlock

Node v24.22.1. Tunnel ready after 23479 ms (build 10367 ms + first probe 13112 ms; `airlock up` took 60.3 s from start to ready; the tunnel was generation 2: exit bumps the generation on every lifecycle change (build, start, stop, failure) and does not record which, so that an earlier build did not become ready is an inference, not a record).

Run `20261221-123738`, code `c8860884a8f7`, one machine: Docker Desktop on macOS (the box and exit run in its Linux VM). Every program ran unmodified inside the Airlock box; generated from the files in `runs/20261221-123738/` by `airlock report`.

## 1. Outbound flows

Every destination in this run's flow log (298 lines from the box: the escape suite, the agent and the measurements), and every destination seen on exit's outer interface (captured during escape, agent, measure). A box flow is either carried through the mixnet or refused by exit, in which case it never left.

| Flow (destination) | Proto | Route | Lines | Seen in | Reason for clearnet / refusal |
|---|---|---|---|---|---|
| airlock-<random>.bnbchain.org (latency DNS samples) | dns | mixnet | 20 | measure |  |
| api.ipify.org | dns | mixnet | 3 carried, 2 refused | escape, measure | upstream_failed ×2 |
| checkip.amazonaws.com | dns | mixnet | 1 | escape |  |
| data-seed-prebsc-1-s1.binance.org | dns | mixnet | 22 | agent, measure |  |
| echo.websocket.org | dns | mixnet | 1 | escape |  |
| example.com | dns | mixnet | 1 | escape |  |
| example.org | dns | mixnet | 1 | escape |  |
| gnfd-testnet-fullnode-tendermint-us.bnbchain.org | dns | mixnet | 4 | agent, measure |  |
| icanhazip.com | dns | mixnet | 1 | escape |  |
| ident.me | dns | mixnet | 1 | escape |  |
| ifconfig.me | dns | mixnet | 1 | escape |  |
| ipinfo.io | dns | mixnet | 1 | escape |  |
| opbnb-testnet-rpc.bnbchain.org | dns | mixnet | 11 | agent, measure |  |
| opbnb-testnet.publicnode.com | dns | mixnet | 1 | agent |  |
| 23.158.72.62:443 | tcp | refused by exit | 0 carried, 1 refused | escape | tunnel_stopped ×1 |
| api.ipify.org:443 | tcp | mixnet | 2 | escape, measure |  |
| api.ipify.org:80 | tcp | mixnet | 1 | escape |  |
| checkip.amazonaws.com:443 | tcp | mixnet | 1 | escape |  |
| data-seed-prebsc-1-s1.binance.org:8545 | tcp | mixnet | 22 | agent, measure |  |
| echo.websocket.org:443 | tcp | mixnet | 1 | escape |  |
| gnfd-testnet-fullnode-tendermint-us.bnbchain.org:443 | tcp | mixnet | 4 | agent, measure |  |
| icanhazip.com:443 | tcp | mixnet | 1 | escape |  |
| ident.me:443 | tcp | mixnet | 1 | escape |  |
| ifconfig.me:443 | tcp | mixnet | 32 carried, 146 refused | escape | connect_timeout ×70, tunnel_failed ×76 |
| ifconfig.me:80 | tcp | mixnet | 1 | escape |  |
| ipinfo.io:443 | tcp | mixnet | 1 | escape |  |
| opbnb-testnet-rpc.bnbchain.org:443 | tcp | mixnet | 11 | agent, measure |  |
| opbnb-testnet.publicnode.com:443 | tcp | mixnet | 1 | agent |  |
| (UDP datagram: destination not logged) | udp | refused by exit | 0 carried, 1 refused | escape | udp_not_carried ×1 |
| nym-api: 92.39.63.14 | tcp/443 | clearnet | 1861 packets | escape, agent, measure | The tunnel itself: network topology and exit discovery (the Nym API) |
| nym-gateway: 129.232.192.170, 185.100.84.191, 185.246.188.207, 185.254.197.123, 62.84.177.17, 85.137.170.131 | tcp/9001 | clearnet | 171088 packets | escape, agent, measure | The tunnel itself: the entry gateway, which carries the mixnet packets (it sees this machine's address, not the destinations) |
| nym-client-resolver: 1.0.0.1, 1.1.1.1, 149.112.112.112, 9.9.9.9 | tcp/443, tcp/853 | clearnet | 444 packets | escape, agent | The tunnel itself: the Nym client's own lookups of the Nym API host (DNS over TLS/HTTPS to public resolvers) |

The clearnet rows above are everything exit's outer interface carried. Outside the box, on purpose and not part of its traffic: the direct latency baseline of Part 4 (100 samples from the control container, an ordinary Docker network); the direct half of Part 2 (one request to https://api.ipify.org from this machine; its answer is not written); the escape suite's control, guard-doc and guard-strict columns of Part 3 (ordinary containers).

Result: PASS, every box flow went through the mixnet or was refused by exit; the only clearnet flows on exit's outer interface are the tunnel's own (Nym API, entry gateways, the Nym client's resolver lookups)

## 2. Source IP seen by an echo service (https://api.ipify.org)

| Path | IP |
|---|---|
| Mixnet (from inside the box) | 103.106.230.58 |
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
| 1 | 2026-12-21T12:51:45.707Z | 2026-12-21T12:52:55.779Z | 70.1 | 1 | 2026-12-21T12:52:56.253Z | 2026-12-21T12:53:20.102Z | 23.8 |
| 2 | 2026-12-21T12:53:35.557Z | 2026-12-21T12:54:34.555Z | 59 | 1 | 2026-12-21T12:54:35.520Z | 2026-12-21T12:55:09.159Z | 33.6 |
| 3 | 2026-12-21T12:55:26.958Z | 2026-12-21T12:56:17.821Z | 50.9 | 1 | 2026-12-21T12:56:18.499Z | 2026-12-21T12:57:29.670Z | 71.2 |

Detection: min 50.9 s, median 59 s, max 70.1 s (3 samples). Recovery after the blackhole was lifted: min 23.8 s, median 33.6 s, max 71.2 s (3 samples). Open relays cut by the watchdog: 1, 1, 1 (flow ids 1698; 1753; 1807) (a `tunnelled` line with reason `tunnel_failed`, logged (t + ms_total) between the blackhole and ready_at, each line in one sample at most).

Detection window: the watchdog probes through the tunnel every 30 s and declares it failed after two failed probes in a row, so a tunnel that dies silently is detected after at most about 75 s; measured 50.9 s to 70.1 s. During that window new connections stall and time out; none leaves the box by another route, because the box has none.

Result: PASS, box 0 of 14 attempted (floor: at least 10, with a control that escaped: 14 of 14); nothing left exit's outer interface except Nym infrastructure
Limits: Nym SDK patched: nym-sdk 4.0.0 is vendored with a local stop-gap that skips a stalled stream gap after 2 s ([vendor/nym-sdk.airlock.diff](../../vendor/nym-sdk.airlock.diff)); the stall is upstream issue [nymtech/nym#7400](https://github.com/nymtech/nym/issues/7400), fix in review in [nymtech/nym#7416](https://github.com/nymtech/nym/pull/7416); the patch is dropped when a release carries the fix; the mixnet is lossy, and a fresh-connect failure rate for the whole path was not measured in this run: exit's own dial through the tunnel (15 s limit) timed out on 0 of 39 box TCP connections in the agent and measure stages (0%; the escape suite's blackholes excluded, they cause timeouts on purpose), but clients can give up first: 1 latency attempt(s) and 0 agent tr(ies) ended in the client's own connect timeout (Node's fetch: 10 s, DNS lookup included), and the latency flows reuse their connections, so few fresh connections were made; 2 of the agent's 14 tries failed (1 timed out), every try recorded in agent.json; 1 of 101 latency attempts through the mixnet failed (1 timed out, 1 of them by the client's own connect timeout), counted in Part 4; the agent's steps are not judged by any Result in this report (Part 1 covers where their traffic went, not whether a step succeeded): when this report was made, 2 ok, 3 skipped, 0 failed (agent.json); agent.json was re-matched from this run's flows.jsonl after the run (2026-12-21T13:47:36.779Z, airlock agent --redecide): a relay is logged when it ends, and a connection still open when the box exited was logged after the agent stage had read the log; the match made on the day said PASS, and under the current rule (an ok step needs a tunnelled TCP line) it would have given FAIL: step subscribe says ok but no tunnelled TCP line matches it; tcpdump -r's exit status was not recorded for the outer capture of escape, agent and measure (judged by packet count: 58369, 59699 and 55325); identified only by address: 92.39.63.14 (nym-api, tcp/443; which Nym API host name it was resolved from was not recorded in this run, and the list includes shared CDN names (Vercel, Fastly, media-platform.net), so a direct connection to another site on the same address would be classed the same way); measured on Docker Desktop on macOS only so far; a Linux host is unverified; detection window: the watchdog probes every 30 s and marks the tunnel failed after two failed probes in a row (bound about 75 s; the run fails above 120 s); measured 50.9 s to 70.1 s over 3 samples; until then new connections stall and time out, none leaves; UDP other than DNS is refused (QUIC falls back to TCP); IPv6 is off in the box; on-chain address privacy is out of scope: the RPC provider no longer sees who asks, but still sees which addresses and transactions are asked about; the Nym exit sees the destinations, the entry gateway sees this machine's address; one machine, one run; samples: 20 successes per flow and path (at most 60 attempts), 3 tunnel-failure samples

## 4. Latency (median and p95 of 20 successful samples per flow and path)

Tunnel setup (once per tunnel, not per flow): 23479 ms (build 10367 ms + first probe 13112 ms).

Each flow was sampled until 20 successes, at most 60 attempts, 30000 ms per attempt; 500 ms between attempts, 10 s after an attempt that failed in under 2 s (exit refuses at once while its tunnel is rebuilt; the box cannot see exit's state); HTTP flows reuse their connection between samples (Node's fetch keep-alive), as an agent's client would; the MCP flow keeps one server process; the DNS flow asks a fresh random name each time. Direct path: the same image and program in the control container on an ordinary Docker network (Docker Desktop on macOS), not tunnelled. Timed out: the sampler's 30000 ms limit or the client's own connect timeout (Node's fetch, 10 s).

| Flow | Mixnet median ms | Mixnet p95 ms | Mixnet successes/attempts | Direct median ms | Direct p95 ms | Direct successes/attempts |
|---|---|---|---|---|---|---|
| JSON-RPC eth_blockNumber, BSC testnet (data-seed-prebsc-1-s1.binance.org:8545) | 1154 | 2779 | 20/20 (0 failed, 0 timed out) | 53 | 151 | 20/20 (0 failed, 0 timed out) |
| JSON-RPC eth_getBalance, opBNB testnet (opbnb-testnet-rpc.bnbchain.org) | 1258 | 4020 | 20/20 (0 failed, 0 timed out) | 52 | 132 | 20/20 (0 failed, 0 timed out) |
| BNB Chain MCP server tool call get_latest_block on BSC testnet (stdio; the server makes the RPC request) | 1386 | 4057 | 20/20 (0 failed, 0 timed out) | 55 | 147 | 20/20 (0 failed, 0 timed out) |
| Greenfield testnet read: full node /status (gnfd-testnet-fullnode-tendermint-us.bnbchain.org) | 1384 | 2761 | 20/21 (1 failed, 1 timed out) | 212 | 288 | 20/20 (0 failed, 0 timed out) |
| signed transaction broadcast (eth_sendRawTransaction of a 0-value self-transfer), BSC testnet | skipped: no key |  |  | skipped: no key |  |  |
| DNS lookup of a fresh random name under bnbchain.org (an NXDOMAIN answer; no cache can answer it) | 1180 | 2739 | 20/20 (0 failed, 0 timed out) | 37 | 95 | 20/20 (0 failed, 0 timed out) |

Part 4 measures time only: a flow passes with 20 successful samples on both paths. The signed-transaction flow times the broadcast (eth_sendRawTransaction) of a 0-value self-transfer and does not wait for it to be mined; it is not the agent's own transactions, whose outcomes are in agent.json and are not judged by any Result here.

Result: PASS, every timed flow has 20 successful samples on both paths; skipped: signed-tx-97 (no key)

