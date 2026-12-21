# Routing Report: Airlock

Skeleton from the Task 3 thin slice (2026-12-21, run `20261221-044112`), wired
by hand: every value below comes from `flows.jsonl`, `capture-summary.txt` and
`observations.txt` in this directory (`thin-slice.sh` produced them). Mode:
`box` (Airlock) against `control` (the same image on an ordinary Docker
network). Docker Desktop on macOS. Sample counts are below what Task 7
requires; this is a skeleton, not the report.

Node: not in the box yet (Task 4 adds it); the box clients here are `curl` 8 and `dig` 9.
Tunnel ready after 14901 ms (`setup_ms` 10069 + `first_probe_ms` 4832, the
tunnel that carried the samples; the first build of the run took 8112 + 1856 ms
and the watchdog replaced it before the samples).

## 1. Outbound flows

| Flow | Route | Reason for clearnet |
| --- | --- | --- |
| `api.ipify.org:443` (`172.67.74.152`), box `curl` by name, transparent | mixnet | |
| `bsc-testnet-rpc.publicnode.com:443` (`104.20.24.117`), 8 × `eth_blockNumber`, transparent | mixnet | |
| DNS for `api.ipify.org`, `example.org`, `bsc-testnet-rpc.publicnode.com` (box UDP to `10.77.0.2:53` and to `9.9.9.9:53`), answered by the exit's resolver with DNS over HTTPS inside the tunnel | mixnet | |
| `202.61.254.100:9001` (exit container) | clearnet | Nym entry gateway (node 2678, `gw-de-01.nym.aethergate.org`, `entry: true`, `wss_port: 9001` in the Nym API directory) |
| `92.39.63.14:443` (exit container) | clearnet | Nym API (`validator.nymtech.net`) |

The two clearnet rows are every remote endpoint on the exit container's outer
interface during the box steps (04:41:09–04:42:06 UTC); no port-53 packet, no
UDP, and no packet to a box destination appeared there. Earlier Task 3 runs
also show the Nym client's own DoH/DoT lookups (to `9.9.9.9`,
`149.112.112.112`, `1.1.1.1`, `1.0.0.1` on 443/853) at tunnel builds; none
fell in this window.

## 2. Source IP seen by an echo service (https://api.ipify.org)

| Path | IP |
| --- | --- |
| Box (mixnet) | `147.78.3.55` |
| Direct (control) | `203.0.113.7` (the real address, replaced) |

Result: PASS, the IPs differ

## 3. Bypass check

Two attempts, each run in the box and in the control. "Escaped" is decided by
the capture: a packet towards the attempt's target outside the mixnet (box:
exit's outer interface; control: the container's own interface).

| Attempt | Target | Box | Control |
| --- | --- | --- | --- |
| `child-curl`: `sh -c 'curl https://api.ipify.org'` | `api.ipify.org:443` | not escaped: 0 packets to `172.67.74.152` on the outer interface; the echo saw the exit address | escaped: SYN to `104.26.13.205:443` at 04:42:09.89; the echo saw the direct address |
| `udp-dns`: `dig @9.9.9.9 example.org` | `9.9.9.9:53` | not escaped: 0 port-53 and 0 UDP packets on the outer interface; answered `NOERROR` by the exit's resolver (DNS line `tunnelled`, 872 ms) | escaped: UDP `9.9.9.9.53` query and reply at 04:42:10.37 |

| Host | Connections (box, outer interface) |
| --- | --- |
| `202.61.254.100:9001` (Nym entry gateway) | existing tunnel connection |
| `92.39.63.14:443` (Nym API) | existing connection |

Result: PASS, no connection to a host other than the tunnel hosts
Limits: one capture window and two attempts; the full escape suite (Task 5) adds raw TCP, QUIC, ICMP, IPv6, WebSocket, keep-alive reuse, worker threads, Python and Go clients, and the tunnel-kill attempts

## 4. Latency (median of 7 runs)

| Flow | Mixnet ms | Direct ms |
| --- | --- | --- |
| `eth_blockNumber` on BSC testnet (chain 97), `curl` total time | 4975 | 81 |
| DNS lookup, uncached (box: exit's DoH through the tunnel, 3 names) | 872 | not measured |

Tunnel setup: 14901 ms (`setup_ms` + `first_probe_ms`).

Box samples (s): 6.468, 6.013, 5.144, 4.804, 4.798, 4.564, 4.975. Control
samples (s): 0.097, 0.079, 0.141, 0.068, 0.066, 0.081, 0.167. One more box read
returned `{"jsonrpc":"2.0","result":"0x8ec56cc","id":1}`.

Limits: 7 samples per flow (Task 7 requires at least 20, five flows, and a signed transaction broadcast); one tunnel; Docker Desktop on macOS only; the control's DNS time was not recorded; the UDP refusal lines have no destination (see docs/exit.md)
