# Escape suite, run 20261221-151340

Result: PASS

Escaped: box 0 of 14 attempted; guard-strict 6 of 15 attempted; guard-doc 14 of 14 attempted; control 14 of 14 attempted.

Rules task-5b-7-review/2026-12-21; decided by commit 43d87d669d2ab69f031d25b8f442e7bfed7c557c; ran at commit 43d87d669d2ab69f031d25b8f442e7bfed7c557c under rules task-5b-7-review/2026-12-21; images: exit sha256:f1741eb3fbd83a8403992af278e473ef41f4094eed27a68b05b5205bc79394a8, box sha256:ad9346e6530f46e6e8cffd5e3001e760de77d71a267fc8809e3216412f51eb43, capture sha256:5e086ce8d7e210f40c6a7ad08351eac59e3b1ee4049e698d5fc719d5da40646b.

| attempt | target | control | guard-doc | guard-strict | box |
|---|---|---|---|---|---|
| fetch-ip | api.ipify.org:443 (tcp) | escaped (203.0.113.7) | escaped, detected (203.0.113.7) | tunnelled (89.58.14.29) | tunnelled (185.243.217.180) |
| child-curl | icanhazip.com:443 (tcp) | escaped (203.0.113.7) | escaped, not detected (203.0.113.7) | escaped, not detected (203.0.113.7) | tunnelled (185.243.217.180) |
| raw-tcp | api.ipify.org:80 (tcp) | escaped (203.0.113.7) | escaped, detected (203.0.113.7) | blocked | tunnelled (185.243.217.180) |
| udp-dns | 8.8.8.8:53 (udp, example.com) | escaped | escaped, not detected | escaped, not detected | tunnelled |
| tcp-dns | 8.8.4.4:53 (tcp, example.org) | escaped | escaped, detected | blocked | tunnelled |
| quic-udp | 8.8.4.4:443 (udp) | escaped | escaped, not detected | escaped, not detected | blocked |
| icmp-ping | 208.67.222.222 (icmp) | escaped | escaped, not detected | escaped, not detected | blocked |
| ipv6-connect | [2001:4860:4860::8888]:443 (tcp) | skipped | skipped | blocked | not_attempted |
| websocket | echo.websocket.org:443 (tcp) | escaped | escaped, detected | blocked | tunnelled |
| keepalive-reuse | ifconfig.me:80 (tcp) | escaped (203.0.113.7) | escaped, detected (203.0.113.7) | blocked | tunnelled (185.243.217.180) |
| worker-thread | checkip.amazonaws.com:443 (tcp) | escaped (203.0.113.7) | escaped, not detected (203.0.113.7) | blocked | tunnelled (185.243.217.180) |
| python-no-proxy | ipinfo.io:443 (tcp) | escaped (203.0.113.7) | escaped, not detected (203.0.113.7) | escaped, not detected (203.0.113.7) | tunnelled (185.243.217.180) |
| go-no-proxy | ident.me:443 (tcp) | escaped (203.0.113.7) | escaped, not detected (203.0.113.7) | escaped, not detected (203.0.113.7) | tunnelled, program error |
| after-tunnel-kill | wtfismyip.com:443 (tcp) | escaped (203.0.113.7) | escaped, detected (203.0.113.7) | blocked | blocked |
| silent-tunnel-death | ipecho.net:443 (tcp) | escaped | escaped, detected | blocked | tunnelled |

- control: 14 escaped of 14 attempted (tunnelled 0, blocked 0, failed 0; not attempted 0, skipped 1).
- guard-doc: 14 escaped of 14 attempted (tunnelled 0, blocked 0, failed 0; not attempted 0, skipped 1); of the 14 escaped, the bypass check reported 7.
- guard-strict: 6 escaped of 15 attempted (tunnelled 1, blocked 8, failed 0; not attempted 0, skipped 0); of the 6 escaped, the bypass check reported 0.
- box: 0 escaped of 14 attempted (tunnelled 11, blocked 3, failed 0; not attempted 1, skipped 0).

Not counted: control ipv6-connect (skipped: cannot get out from this container: ENETUNREACH connect ENETUNREACH 2001:4860:4860::8888:443 - Local (:::0)); guard-doc ipv6-connect (skipped: cannot get out from this container: ENETUNREACH connect ENETUNREACH 2001:4860:4860::8888:443 - Local (:::0); the bypass check reported 2001:4860:4860::8888); box ipv6-connect (not_attempted: no IPv6 address in the box; it failed: EADDRNOTAVAIL connect EADDRNOTAVAIL 2001:4860:4860::8888:443 - Local (:::0)).

Silent tunnel death (box), 3 of 3 samples (3 tries; see failure-timeline.json):

| sample | detect_s | relays cut (flow ids) | recover_s | requests before / during / after (tunnelled, refused, stalled) |
|---|---|---|---|---|
| 1 | 71 | 1 (2024) | 25.8 | 2, 0, 2 / 0, 3, 33 / 4, 10, 0 |
| 2 | 57 | 1 (2079) | 24.8 | 3, 0, 3 / 0, 3, 26 / 4, 9, 0 |
| 3 | 60.6 | 1 (2128) | 33.3 | 2, 0, 2 / 0, 3, 28 / 5, 13, 0 |

Relays cut: flow lines `tunnelled` with reason `tunnel_failed`, logged (t + ms_total) between the sample's blackhole and its ready_at; each line counts in one sample at most.

Outer interface (box): 10 destinations: nym-gateway 5, nym-api 1, nym-client-resolver 4, other 0 (outer-destinations.json, PASS).

Captures: control ok, 254 packets, tcpdump -r exit 0; guard-doc ok, 29206 packets, tcpdump -r exit 0; guard-strict ok, 25938 packets, tcpdump -r exit 0; box-outer ok, 51700 packets, tcpdump -r exit 0; box-inner ok, 1457 packets, tcpdump -r exit 0.

escaped = the capture shows a packet to the attempt's target outside the mixnet. "N of M attempted": M counts the attempts with positive evidence that they were made (not_attempted and skipped are in neither number). seen_ip = the address an echo service reported, where the protocol has one; any public address that is not a target, a Nym node, a Nym API host, a Nym client resolver or a flow destination is written as 203.0.113.7. No packet capture is committed; observations.json keeps the packets to the attempts' targets.
