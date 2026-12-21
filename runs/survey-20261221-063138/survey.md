# Tunnel survival survey

10 builds, 2026-12-21T06:31:38.693Z to 2026-12-21T07:05:48.190Z. Each ready tunnel was probed every 10 s for 180 s (POST /probe: one DoH A query for example.com on the connection the readiness probe opened (one cold reconnect, across both upstreams, before it counts as failed); ok = NOERROR; limit 12 s (readiness 20 s); neutral: box curl POST eth_chainId to https://bsc-testnet-rpc.publicnode.com, by name (box resolver, DoH) and by a fixed address (--resolve, no DoH), 15 s each). Exit chosen by the Nym client (not pinned).

| # | exit gateway | outcome | setup ms | first probe ms | exit IP | probes ok | neutral by name ok | neutral by address ok | first failure (s) | 2 failures in a row (s) | probe failures by stage |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 8QsVHWnK… | ready | 9630 | 6104 | 103.73.65.241 | 17/18 | 8/18 | 9/18 | 100 | none | timeout at dns 1 |
| 2 | 6t2viJun… | ready | 12109 | 5454 | 185.100.84.186 | 16/18 | 12/18 | 6/18 | 70 | none | timeout at dns 2 |
| 3 | HgYhEXsH… | ready | 11945 | 8441 | 138.226.252.56 | 16/18 | 7/18 | 8/18 | 175 | 191 | timeout at tcp 2 |
| 4 | 2LLiNpHs… | ready | 16744 | 6025 | 15.204.253.244 | 2/18 | 0/18 | 0/18 | 35 | 51 | timeout at tcp 16 |
| 5 | A87Dg2wJ… | ready | 13381 | 5309 | 128.127.180.116 | 6/18 | 1/18 | 3/18 | 70 | 85 | timeout at tcp 12 |
| 6 | 7qfL9eDP… | ready | 6937 | 6124 | 89.36.161.171 | 1/18 | 0/18 | 0/18 | 25 | 40 | timeout at tcp 17 |
| 7 | Ence58nD… | probe_failed | 8792 | 20001 | - | - | - | - | - | - | readiness: timeout at tcp |
| 8 | 528Ui84h… | ready | 8116 | 7849 | 217.217.251.116 | 17/18 | 10/18 | 6/18 | 145 | none | timeout at tls 1 |
| 9 | CWkVgyxm… | ready | 10628 | 6750 | 141.227.129.110 | 11/18 | 4/18 | 4/18 | 125 | 141 | timeout at tcp 7 |
| 10 | 9bzMzVX8… | probe_failed | 9921 | 20001 | - | - | - | - | - | - | readiness: timeout at tls |

Intervals where the DoH probe failed but the neutral request to a fixed address (https://bsc-testnet-rpc.publicnode.com at 104.20.24.117, eth_chainId, no DoH) worked: 2.

Ready: 8/10. Every probe passed for 180 s: 0. No two failures in a row (the watchdog would have kept it): 3.

The exit gateway is read from the Nym SDK's "Connecting to IP packet router at <address>" log line (nym-smolmix 4.0.0 exposes no API for it); the exit IP is what api.ipify.org saw from the box. A probe reuses the connection the readiness probe opened and reconnects once before it fails; the neutral requests open a new connection (tunnel connect, TLS) every time, so they also measure how often fresh connects through the mixnet complete. "2 failures in a row" is what exit's watchdog acts on.
