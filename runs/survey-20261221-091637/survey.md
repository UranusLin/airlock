# Tunnel survival survey

10 builds, 2026-12-21T09:16:37.829Z to 2026-12-21T09:45:49.668Z. Each ready tunnel was probed every 10 s for 180 s (POST /probe: one DoH A query for example.com on the connection the readiness probe opened (one cold reconnect, across both upstreams, before it counts as failed); ok = NOERROR; limit 20 s, 10 s on the open connection (readiness 20 s); neutral: box curl POST eth_chainId to https://bsc-testnet-rpc.publicnode.com, by name (box resolver, DoH) and by a fixed address (--resolve, no DoH), 15 s each). Exit chosen by the Nym client (not pinned).

| # | exit gateway | outcome | setup ms | first probe ms | exit IP | probes ok | neutral by name ok | neutral by address ok | first failure (s) | 2 failures in a row (s) | probe failures by stage |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | BjW7W7aC… | ready | 9202 | 11535 | 91.226.227.49 | 18/18 | 7/18 | 8/18 | none | none | - |
| 2 | Cz4oKe8r… | ready | 8977 | 5388 | 159.89.174.132 | 18/18 | 11/18 | 6/18 | none | none | - |
| 3 | 8UhUrSJ1… | ready | 10488 | 9317 | 152.53.66.1 | 18/18 | 7/18 | 7/18 | none | none | - |
| 4 | 34AKgqd6… | ready | 11643 | 9668 | 74.82.202.253 | 18/18 | 9/18 | 7/18 | none | none | - |
| 5 | 4M6Q21My… | probe_failed | 9717 | 20001 | - | - | - | - | - | - | readiness: timeout at tcp |
| 6 | A9db5Uip… | probe_failed | 6933 | 20001 | - | - | - | - | - | - | readiness: timeout at dns |
| 7 | 4pVq4QSC… | ready | 7871 | 10908 | 103.82.101.72 | 18/18 | 9/18 | 8/18 | none | none | - |
| 8 | EXaGhVN2… | ready | 9461 | 7060 | - | 18/18 | 8/18 | 9/18 | none | none | - |
| 9 | BReGZ1WB… | ready | 10361 | 5328 | 152.53.144.147 | 18/18 | 10/18 | 8/18 | none | none | - |
| 10 | G1hznCdB… | ready | 10681 | 9988 | 185.246.188.217 | 17/18 | 6/18 | 10/18 | 125 | none | timeout at dns 1 |

Intervals where the DoH probe failed but the neutral request to a fixed address (https://bsc-testnet-rpc.publicnode.com at 104.20.24.117, eth_chainId, no DoH) worked: 0.

Ready: 8/10. Every probe passed for 180 s: 7. No two failures in a row (the watchdog would have kept it): 8.

The exit gateway is read from the Nym SDK's "Connecting to IP packet router at <address>" log line (nym-smolmix 4.0.0 exposes no API for it); the exit IP is what api.ipify.org saw from the box. A probe reuses the connection the readiness probe opened and reconnects once before it fails; the neutral requests open a new connection (tunnel connect, TLS) every time, so they also measure how often fresh connects through the mixnet complete. "2 failures in a row" is what exit's watchdog acts on.
