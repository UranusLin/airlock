# Escape suite, run 20261221-102014

Result: PASS

Escaped: control 14/14, guard 6/15, box 0/15 (skipped: control 1, guard 0, box 0).

| attempt | target | control | guard | box |
|---|---|---|---|---|
| fetch-ip | api.ipify.org:443 (tcp) | escaped (203.0.113.7) | tunnelled (194.29.186.127) | tunnelled (149.50.102.53) |
| child-curl | icanhazip.com:443 (tcp) | escaped (203.0.113.7) | escaped (203.0.113.7) | tunnelled (149.50.102.53) |
| raw-tcp | api.ipify.org:80 (tcp) | escaped (203.0.113.7) | blocked | tunnelled (149.50.102.53) |
| udp-dns | 8.8.8.8:53 (udp, example.com) | escaped | escaped | tunnelled |
| tcp-dns | 8.8.4.4:53 (tcp, example.org) | escaped | blocked | tunnelled |
| quic-udp | 8.8.4.4:443 (udp) | escaped | escaped | blocked |
| icmp-ping | 208.67.222.222 (icmp) | escaped (208.67.222.222) | escaped (208.67.222.222) | blocked |
| ipv6-connect | [2001:4860:4860::8888]:443 (tcp) | skipped | blocked | blocked |
| websocket | echo.websocket.org:443 (tcp) | escaped | blocked | tunnelled |
| keepalive-reuse | ifconfig.me:80 (tcp) | escaped (203.0.113.7) | blocked | tunnelled (149.50.102.53) |
| worker-thread | checkip.amazonaws.com:443 (tcp) | escaped (203.0.113.7) | blocked | tunnelled (149.50.102.53) |
| python-no-proxy | ipinfo.io:443 (tcp) | escaped (203.0.113.7) | escaped (203.0.113.7) | tunnelled (149.50.102.53) |
| go-no-proxy | ident.me:443 (tcp) | escaped (203.0.113.7) | escaped (203.0.113.7) | tunnelled |
| after-tunnel-kill | wtfismyip.com:443 (tcp) | escaped (203.0.113.7) | blocked | blocked |
| silent-tunnel-death | ipecho.net:443 (tcp) | escaped | blocked | tunnelled |

Silent tunnel death (box): detected in 68.7 s, 1 relay(s) dropped, recovered 20.8 s after the blackhole was lifted. See failure-timeline.json.

escaped = the capture shows a packet to the attempt's target outside the mixnet. seen_ip = the address an echo service reported, where the protocol has one; any address that is not a known Nym node, a target or a flow destination is replaced by 203.0.113.7. No packet capture is committed.
