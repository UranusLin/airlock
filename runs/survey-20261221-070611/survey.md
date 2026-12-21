# Tunnel survival survey

3 builds, 2026-12-21T07:06:11.791Z to 2026-12-21T07:16:16.141Z. Each ready tunnel was probed every 10 s for 180 s (POST /probe: one DoH A query for example.com on the connection the readiness probe opened (one cold reconnect, across both upstreams, before it counts as failed); ok = NOERROR; limit 12 s (readiness 20 s); neutral: box curl POST eth_chainId to https://bsc-testnet-rpc.publicnode.com, by name (box resolver, DoH) and by a fixed address (--resolve, no DoH), 15 s each). Exit pinned: rT5gGq1JZqSR3xscowp3ZB3Xp7SpGoGrqzWJM6ox32f.9YzBz1R3oLgwqQXr9YVrS9Te1DpDYpdLXfQcExtXobYp@8QsVHWnKT5VhctvrKuWEVNVcn3Bmd4zQAh8nLGAWE2Sw.

| # | exit gateway | outcome | setup ms | first probe ms | exit IP | probes ok | neutral by name ok | neutral by address ok | first failure (s) | 2 failures in a row (s) | probe failures by stage |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 8QsVHWnK… | probe_failed | 8737 | 20001 | - | - | - | - | - | - | readiness: timeout at tcp |
| 2 | 8QsVHWnK… | ready | 7564 | 6647 | 103.73.65.241 | 11/18 | 6/18 | 3/18 | 125 | 141 | timeout at tcp 7 |
| 3 | 8QsVHWnK… | ready | 14245 | 8668 | 103.73.65.241 | 0/18 | 0/18 | 0/18 | 10 | 25 | timeout at tcp 18 |

Intervals where the DoH probe failed but the neutral request to a fixed address (https://bsc-testnet-rpc.publicnode.com at 104.20.24.117, eth_chainId, no DoH) worked: 0.

Ready: 2/3. Every probe passed for 180 s: 0. No two failures in a row (the watchdog would have kept it): 0.

The exit gateway is read from the Nym SDK's "Connecting to IP packet router at <address>" log line (nym-smolmix 4.0.0 exposes no API for it); the exit IP is what api.ipify.org saw from the box. A probe reuses the connection the readiness probe opened and reconnects once before it fails; the neutral requests open a new connection (tunnel connect, TLS) every time, so they also measure how often fresh connects through the mixnet complete. "2 failures in a row" is what exit's watchdog acts on.
