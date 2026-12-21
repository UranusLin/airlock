# Escape suite, run 20261221-123738

Result: PASS

Escaped: box 0 of 14 attempted; guard-strict 6 of 15 attempted; guard-doc 14 of 14 attempted; control 14 of 14 attempted.

Rules task-5b-7-review/2026-12-21; decided by commit 4a90e685a317e22154d294ee2f28bb38a5eaec9b, re-assembled 2026-12-21T13:47:13.222Z from observations.json; ran at commit 1adfa849f2156b5ee4379c2b139b99605b35718a under rules task-5-review/2026-12-21; images: exit sha256:3c0b95c0539d663ab0f0fce4c8dc6ab6e970a90e4916125cc96b3d203f4c35dc, box sha256:9d8d3ea042ada61d58b0e675757c423745afa479088ca53f202da3405d981362, capture sha256:73099b182c0e249586c5cb4af151d3d641c625dcaa430468904ae2c99e3bef2d.

| attempt | target | control | guard-doc | guard-strict | box |
|---|---|---|---|---|---|
| fetch-ip | api.ipify.org:443 (tcp) | escaped (203.0.113.7) | escaped, detected (203.0.113.7) | tunnelled (31.14.238.220) | tunnelled, program error |
| child-curl | icanhazip.com:443 (tcp) | escaped (203.0.113.7) | escaped, not detected (203.0.113.7) | escaped, not detected (203.0.113.7) | tunnelled (109.199.120.30) |
| raw-tcp | api.ipify.org:80 (tcp) | escaped (203.0.113.7) | escaped, detected (203.0.113.7) | blocked | tunnelled (109.199.120.30) |
| udp-dns | 8.8.8.8:53 (udp, example.com) | escaped | escaped, not detected | escaped, not detected | tunnelled |
| tcp-dns | 8.8.4.4:53 (tcp, example.org) | escaped | escaped, detected | blocked | tunnelled |
| quic-udp | 8.8.4.4:443 (udp) | escaped | escaped, not detected | escaped, not detected | blocked |
| icmp-ping | 208.67.222.222 (icmp) | escaped | escaped, not detected | escaped, not detected | blocked |
| ipv6-connect | [2001:4860:4860::8888]:443 (tcp) | skipped | skipped | blocked | not_attempted |
| websocket | echo.websocket.org:443 (tcp) | escaped | escaped, detected | blocked | tunnelled |
| keepalive-reuse | ifconfig.me:80 (tcp) | escaped (203.0.113.7) | escaped, detected (203.0.113.7) | blocked | tunnelled (109.199.120.30) |
| worker-thread | checkip.amazonaws.com:443 (tcp) | escaped (203.0.113.7) | escaped, not detected (203.0.113.7) | blocked | tunnelled (109.199.120.30) |
| python-no-proxy | ipinfo.io:443 (tcp) | escaped (203.0.113.7) | escaped, not detected (203.0.113.7) | escaped, not detected (203.0.113.7) | tunnelled (109.199.120.30) |
| go-no-proxy | ident.me:443 (tcp) | escaped (203.0.113.7) | escaped, not detected (203.0.113.7) | escaped, not detected (203.0.113.7) | tunnelled (109.199.120.30) |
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
| 1 | 70.1 | 1 (1698) | 23.8 | 2, 0, 3 / 0, 3, 32 / 5, 9, 0 |
| 2 | 59 | 1 (1753) | 33.6 | 2, 0, 3 / 0, 2, 27 / 7, 12, 0 |
| 3 | 50.9 | 1 (1807) | 71.2 | 1, 0, 4 / 0, 3, 23 / 5, 32, 0 |

Relays cut: flow lines `tunnelled` with reason `tunnel_failed`, logged (t + ms_total) between the sample's blackhole and its ready_at; each line counts in one sample at most.

Outer interface (box): 11 destinations: nym-gateway 6, nym-api 1, nym-client-resolver 4, other 0 (outer-destinations.json, PASS).

Identified only by a shared-hosting address (or a name not recorded): 92.39.63.14 (tcp/443).

Captures: control ok, 102 packets (exit status not recorded in this run); guard-doc ok, 99 packets (exit status not recorded in this run); guard-strict ok, 35 packets (exit status not recorded in this run); box-outer ok, 58369 packets (exit status not recorded in this run); box-inner ok, 778 packets (exit status not recorded in this run).

escaped = the capture shows a packet to the attempt's target outside the mixnet. "N of M attempted": M counts the attempts with positive evidence that they were made (not_attempted and skipped are in neither number). seen_ip = the address an echo service reported, where the protocol has one; any public address that is not a target, a Nym node, a Nym API host, a Nym client resolver or a flow destination is written as 203.0.113.7. No packet capture is committed; observations.json keeps the packets to the attempts' targets.
