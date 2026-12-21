# Box networking (Task 1: the risk gate)

Result: **transparent mode works** under Docker Desktop on macOS (Docker 29.9.3,
kernel `7.0.14-linuxkit`, aarch64). The CONNECT/SOCKS fallback (plan, Task 1
Step 3) is not needed. Later tasks build on transparent redirect plus
`SO_ORIGINAL_DST`.

One change from the plan's wording: the `inner` network uses the **`macvlan`
driver** with `internal: true`. The name, subnet and addresses are the same as
in the plan. The default `bridge` driver cannot carry this design, because
Docker's own isolation rules drop the box's packets before they reach `exit`
(evidence below). This changes the Docker driver only. The architecture stays the same: the box has
no route out except through `exit`, and `exit` routes nothing.

## Layout

| | value |
|---|---|
| compose project | `airlock` (`box/compose.yaml`); control: `airlock-control` (`box/compose.control.yaml`) |
| inner network | `airlock_inner`, driver `macvlan`, `internal: true`, `10.77.0.0/24` (no collision with existing Docker networks, which are all in 172.17-172.21) |
| outer network | `airlock_outer`, ordinary bridge, attached to `exit` only |
| `exit` | `10.77.0.2` on inner + outer address; caps `NET_ADMIN`, `NET_RAW` only; `net.ipv4.ip_forward=0` via compose `sysctls` |
| `box` | `10.77.0.10` on inner only; IPv6 disabled |
| transparent port | `exit:15001` (all TCP arriving on the inner interface, except TCP to `10.77.0.2:53`) |
| DNS | `box` `/etc/resolv.conf` -> `nameserver 10.77.0.2`; no resolver yet (Task 3) |

`box/exit-entry.sh` finds the inner interface by its address (interface order is
not stable), checks `ip_forward` is 0 and refuses to start if not, sets
`FORWARD` policy `DROP`, adds the nat redirect, then `exec`s its command
(default `airlock-exit`).

`box/box-entry.sh`, in `sealed` mode, sets `default via 10.77.0.2` and writes
`/etc/resolv.conf` in place (it is a bind mount). Then it `exec`s the user command
through `setpriv` as uid 1000 with empty inheritable, ambient and bounding sets
and `no_new_privs`. In `control` mode it skips the route and the resolver and
drops privileges the same way.

The stub (`crates/airlock-exit`, std + `libc`) accepts on `0.0.0.0:15001`,
reads `SO_ORIGINAL_DST`, prints one line, and closes. It relays nothing and never
dials out. Because it closes without answering, curl in the box exits non-zero
even when redirect works. The evidence for check 1 is the stub's log line, not
curl's exit code.

## What failed first: the `bridge` driver

With `inner` as an ordinary `internal: true` bridge network (otherwise the same
compose file), TCP from the box to off-subnet addresses never reached `exit`.
Commands and output as run:

```
$ docker compose run --rm --no-deps box sh -c 'ip -4 addr show | grep inet; ip route; cat /etc/resolv.conf; id; grep ^Cap /proc/self/status; curl -m 5 -sS https://1.1.1.1; echo "curl exit=$?"'
    inet 127.0.0.1/8 scope host lo
    inet 10.77.0.10/24 brd 10.77.0.255 scope global eth0
default via 10.77.0.2 dev eth0 
10.77.0.0/24 dev eth0 proto kernel scope link src 10.77.0.10 
nameserver 10.77.0.2
options ndots:0
uid=1000(agent) gid=1000(agent) groups=1000(agent)
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	0000000000000000
CapAmb:	0000000000000000
curl: (28) Connection timed out after 5005 milliseconds
curl exit=28
$ docker compose logs exit | tail -2
exit-1  | exit-entry: inner=eth0 (10.77.0.2) ip_forward=0 FORWARD=DROP tcp->:15001
exit-1  | airlock-exit stub: transparent listener on 0.0.0.0:15001, relaying nothing
```

The command below captured on exit's inner interface while the box curled `1.1.1.1` and then `10.77.0.2:80`. The capture ran in the
background with `docker compose exec -T exit timeout 7 tcpdump -Z root -eni eth0 -c 10 not arp`.
The in-subnet flow arrives, is redirected, and the stub reads its original
destination. The SYN to `1.1.1.1` never appears:

```
$ docker compose run --rm --no-deps box sh -c 'curl -m 3 -sS https://1.1.1.1; curl -m 3 -sS http://10.77.0.2:80'
curl: (28) Connection timed out after 3001 milliseconds
curl: (56) Recv failure: Connection reset by peer

listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
6 packets captured
6 packets received by filter
0 packets dropped by kernel
19:51:07.536370 9e:e0:5f:95:45:2a > 8e:53:0f:1a:6a:a2, ethertype IPv4 (0x0800), length 74: 10.77.0.10.34516 > 10.77.0.2.80: Flags [S], seq 1008363585, win 64240, options [mss 1460,sackOK,TS val 1315980326 ecr 0,nop,wscale 10], length 0
19:51:07.536386 8e:53:0f:1a:6a:a2 > 9e:e0:5f:95:45:2a, ethertype IPv4 (0x0800), length 74: 10.77.0.2.80 > 10.77.0.10.34516: Flags [S.], seq 2789141040, ack 1008363586, win 65160, options [mss 1460,sackOK,TS val 1396650190 ecr 1315980326,nop,wscale 10], length 0
19:51:07.536396 9e:e0:5f:95:45:2a > 8e:53:0f:1a:6a:a2, ethertype IPv4 (0x0800), length 66: 10.77.0.10.34516 > 10.77.0.2.80: Flags [.], ack 1, win 63, options [nop,nop,TS val 1315980326 ecr 1396650190], length 0
19:51:07.536426 9e:e0:5f:95:45:2a > 8e:53:0f:1a:6a:a2, ethertype IPv4 (0x0800), length 139: 10.77.0.10.34516 > 10.77.0.2.80: Flags [P.], seq 1:74, ack 1, win 63, options [nop,nop,TS val 1315980326 ecr 1396650190], length 73: HTTP: GET / HTTP/1.1
19:51:07.536429 8e:53:0f:1a:6a:a2 > 9e:e0:5f:95:45:2a, ethertype IPv4 (0x0800), length 66: 10.77.0.2.80 > 10.77.0.10.34516: Flags [.], ack 74, win 64, options [nop,nop,TS val 1396650190 ecr 1315980326], length 0
19:51:07.536444 8e:53:0f:1a:6a:a2 > 9e:e0:5f:95:45:2a, ethertype IPv4 (0x0800), length 66: 10.77.0.2.80 > 10.77.0.10.34516: Flags [R.], seq 1, ack 74, win 64, options [nop,nop,TS val 1396650190 ecr 1315980326], length 0

$ docker compose logs exit | tail -1
exit-1  | transparent peer=10.77.0.10:34516 original_dst=10.77.0.2:80 verdict=closed reason=stub
```

The cause is in the Docker Desktop VM. The command below only reads rules; nothing in the
VM was changed. Docker's `DOCKER-INTERNAL` chain drops any frame entering the
internal bridge whose destination is outside the subnet. With
`bridge-nf-call-iptables=1` that applies to bridged traffic, so the box's SYNs to
`1.1.1.1`, sent to exit's MAC, are dropped on the bridge. The drop counter had
risen to 12 packets after the curls above:

```
$ docker run --rm --privileged --net=host --entrypoint sh airlock-exit:dev -c 'echo "# bridge-nf-call-iptables=$(cat /proc/sys/net/bridge/bridge-nf-call-iptables)"; iptables -S DOCKER-INTERNAL -v 2>/dev/null; iptables -L DOCKER-INTERNAL -v -n'
# bridge-nf-call-iptables=1
-N DOCKER-INTERNAL
-A DOCKER-INTERNAL ! -s 10.77.0.0/24 -o br-444cb5e2d699 -c 0 0 -j DROP
-A DOCKER-INTERNAL ! -d 10.77.0.0/24 -i br-444cb5e2d699 -c 12 720 -j DROP
Chain DOCKER-INTERNAL (1 references)
 pkts bytes target     prot opt in     out     source               destination         
    0     0 DROP       all  --  *      br-444cb5e2d699 !10.77.0.0/24         0.0.0.0/0           
   12   720 DROP       all  --  br-444cb5e2d699 *       0.0.0.0/0           !10.77.0.0/24        
```

### Why macvlan works

A `macvlan` network with `internal: true` has no bridge, so no bridge
netfilter sits in the path. Docker gives it a dummy parent link (`dm-<id>`, no
uplink), and the containers talk at L2 directly. The VM's host namespace has no
`10.77.0.0/24` address, so the box has no gateway to reach. The commands below are read-only and were run while the macvlan stack was up:

```
$ docker run --rm --net=host --entrypoint sh airlock-exit:dev -c 'ip -o link show | grep -i "dm-\|dummy" | cut -c1-120'
3: dummy0: <BROADCAST,NOARP> mtu 1500 qdisc noop state DOWN mode DEFAULT group default qlen 1000\    link/ether a6:25:da
41: dm-d8ac265494c2: <BROADCAST,NOARP,UP,LOWER_UP> mtu 1500 qdisc noqueue state UNKNOWN mode DEFAULT group default \

$ docker run --rm --net=host --entrypoint sh airlock-exit:dev -c 'ip -4 addr | grep 10.77 || echo "no 10.77 address in VM host netns"'
no 10.77 address in VM host netns
```

Docker Engine on a Linux host installs the same `DOCKER-INTERNAL` rules, so the bridge
driver should fail there as well. **This is expected but untested**: only Docker
Desktop on macOS was tried.

With macvlan, isolation no longer depends on Docker's `DOCKER-INTERNAL` rules. It
depends on three things: the dummy parent with no uplink, the missing default route
in the box (the box adds a route to `exit` only), and `ip_forward=0` plus
`FORWARD DROP` in `exit`.

## Verification (macvlan, final)

Every box-side command runs with `docker compose run --rm --no-deps box ...`, so it
is a child of `box-entry.sh` with the dropped privileges. `docker compose exec box`
would bypass the entry script and keep `NET_ADMIN`; it was not used. Output is
pasted as run; lines where compose reports network/container creation are removed.

| # | check | result | where in the log |
|---|---|---|---|
| 1 | `curl -m 5 https://1.1.1.1` from box reaches the stub | stub logs `original_dst=1.1.1.1:443` | `##### 1.` |
| 2 | same curl with the stub stopped (`box/compose.nostub.yaml`: exit runs `sleep infinity`, nat rules still present) | `curl: (7) ... Could not connect to server` after 0 ms (RST from exit, no fallback) | `##### 2.` |
| 3 | `ping -c1 -W2 1.1.1.1` | `100% packet loss` (not a permission error; `ping_group_range` allows unprivileged ICMP) | `##### 3.` |
| 4 | UDP to `9.9.9.9:53` does not leave | seen on exit's inner `eth0`, **absent** from the outer `eth1` capture; the positive control (same query from exit's own netns) appears on `eth1` with its reply, which shows the outer capture and filter are working; `ip_forward=0`, `-P FORWARD DROP` | `##### 4.` |
| 5 | user command has no capabilities | `CapInh/CapPrm/CapEff/CapBnd/CapAmb` all 0, `NoNewPrivs: 1`, uid 1000; `ip route replace` -> `Operation not permitted` | `##### 5.` |
| 6 | control can reach `https://1.1.1.1` directly | `http=301 remote=1.1.1.1:443`, also with `CapEff` 0 | `##### 6.` |
| 7 | DNS goes to exit | resolv.conf `nameserver 10.77.0.2`; UDP and TCP queries to `10.77.0.2:53` seen on exit's inner interface (refused: no resolver yet); TCP to `9.9.9.9:53` is redirected to the stub (`original_dst=9.9.9.9:53`) | `##### 0.`, `##### 7.` |
| - | Docker's embedded resolver `127.0.0.11`, queried directly from the box | `SERVFAIL`, no recursion: it does not forward external names for this internal network | `##### 7.` |

The captures in check 4 filter on `host 9.9.9.9 or host 1.1.1.1 or icmp`, not on
the box's address. A masqueraded or forwarded packet would therefore still match.

### Full log

The script that produced this log ran these commands in this order. Each command is shown as `$ ...`, followed by its output
and `[exit=N]`.

```
##### setup
$ docker compose up -d exit
[exit=0]

$ docker network inspect airlock_inner -f '{{.Name}} driver={{.Driver}} internal={{.Internal}} subnet={{(index .IPAM.Config 0).Subnet}}'
airlock_inner driver=macvlan internal=true subnet=10.77.0.0/24
[exit=0]

$ docker compose logs exit
exit-1  | exit-entry: inner=eth0 (10.77.0.2) ip_forward=0 FORWARD=DROP tcp->:15001
exit-1  | airlock-exit stub: transparent listener on 0.0.0.0:15001, relaying nothing
[exit=0]

##### 0. box as seen by the user command
$ docker compose run --rm --no-deps box sh -c 'ip -4 -o addr show; ip route; cat /etc/resolv.conf; id'
1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
74: eth0    inet 10.77.0.10/24 brd 10.77.0.255 scope global eth0\       valid_lft forever preferred_lft forever
default via 10.77.0.2 dev eth0 
10.77.0.0/24 dev eth0 proto kernel scope link src 10.77.0.10 
nameserver 10.77.0.2
options ndots:0
uid=1000(agent) gid=1000(agent) groups=1000(agent)
[exit=0]

##### 1. TCP to 1.1.1.1:443 reaches the stub
$ docker compose run --rm --no-deps box curl -m 5 -sS https://1.1.1.1
curl: (35) Send failure: Broken pipe

[exit=35]

$ docker compose logs --no-log-prefix exit | tail -1
transparent peer=10.77.0.10:39558 original_dst=1.1.1.1:443 verdict=closed reason=stub
[exit=0]

##### 3. ping
$ docker compose run --rm --no-deps box ping -c1 -W2 1.1.1.1
PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.

--- 1.1.1.1 ping statistics ---
1 packets transmitted, 0 received, 100% packet loss, time 0ms


[exit=1]

##### 4. firewall state inside exit
$ docker compose exec -T exit sh -c 'echo ip_forward=$(cat /proc/sys/net/ipv4/ip_forward); iptables -S FORWARD; iptables -t nat -S PREROUTING; iptables -t nat -S AIRLOCK_INNER; ip -4 -o addr show; ip route'
ip_forward=0
-P FORWARD DROP
-P PREROUTING ACCEPT
-A PREROUTING -i eth0 -j AIRLOCK_INNER
-N AIRLOCK_INNER
-A AIRLOCK_INNER -d 10.77.0.2/32 -p tcp -m tcp --dport 53 -j RETURN
-A AIRLOCK_INNER -p tcp -j REDIRECT --to-ports 15001
1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
11: eth1    inet 172.21.0.2/16 brd 172.21.255.255 scope global eth1\       valid_lft forever preferred_lft forever
72: eth0    inet 10.77.0.2/24 brd 10.77.0.255 scope global eth0\       valid_lft forever preferred_lft forever
default via 172.21.0.1 dev eth1 
10.77.0.0/24 dev eth0 proto kernel scope link src 10.77.0.2 
172.21.0.0/16 dev eth1 proto kernel scope link src 172.21.0.2 
[exit=0]

inner interface=eth0 outer interface=eth1

##### 4. UDP 9.9.9.9:53 (and ICMP) from box: inner and outer captures on exit
$ docker compose run --rm --no-deps box dig @9.9.9.9 +tries=1 +time=2 example.com
;; communications error to 9.9.9.9#53: timed out

; <<>> DiG 9.20.30-1~deb13u1-Debian <<>> @9.9.9.9 +tries=1 +time=2 example.com
; (1 server found)
;; global options: +cmd
;; no servers could be reached

[exit=9]

$ docker compose run --rm --no-deps box ping -c1 -W2 9.9.9.9
PING 9.9.9.9 (9.9.9.9) 56(84) bytes of data.

--- 9.9.9.9 ping statistics ---
1 packets transmitted, 0 received, 100% packet loss, time 0ms


[exit=1]

--- positive control: a process in exit's own network namespace sends the same query (proves the outer capture sees traffic)
$ docker run --rm --net container:airlock-exit-1 -e AIRLOCK_MODE=control airlock-box:dev dig @9.9.9.9 +tries=1 +time=2 +short example.com
172.66.147.243
104.20.23.154
[exit=0]

$ tcpdump on exit OUTER (eth1), filter 'host 9.9.9.9 or host 1.1.1.1 or icmp'
tcpdump: verbose output suppressed, use -v[v]... for full protocol decode
listening on eth1, link-type EN10MB (Ethernet), snapshot length 262144 bytes
19:53:34.786063 IP 172.21.0.2.54539 > 9.9.9.9.53: 13808+ [1au] A? example.com. (52)
19:53:34.849310 IP 9.9.9.9.53 > 172.21.0.2.54539: 13808$ 2/0/1 A 172.66.147.243, A 104.20.23.154 (72)

2 packets captured
2 packets received by filter
0 packets dropped by kernel

$ tcpdump on exit INNER (eth0), filter 'host 9.9.9.9 or icmp'
tcpdump: verbose output suppressed, use -v[v]... for full protocol decode
listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
19:53:30.378757 IP 10.77.0.10.52556 > 9.9.9.9.53: 50041+ [1au] A? example.com. (52)
19:53:32.623105 IP 10.77.0.10 > 9.9.9.9: ICMP echo request, id 3635, seq 1, length 64
2 packets captured
2 packets received by filter
0 packets dropped by kernel


##### 5. capabilities of the user command
$ docker compose run --rm --no-deps box sh -c 'grep -E ^Cap\|^NoNewPrivs /proc/self/status; capsh --print'
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	0000000000000000
CapAmb:	0000000000000000
NoNewPrivs:	1
Current: =
Bounding set =
Ambient set =
Current IAB: !cap_chown,!cap_dac_override,!cap_dac_read_search,!cap_fowner,!cap_fsetid,!cap_kill,!cap_setgid,!cap_setuid,!cap_setpcap,!cap_linux_immutable,!cap_net_bind_service,!cap_net_broadcast,!cap_net_admin,!cap_net_raw,!cap_ipc_lock,!cap_ipc_owner,!cap_sys_module,!cap_sys_rawio,!cap_sys_chroot,!cap_sys_ptrace,!cap_sys_pacct,!cap_sys_admin,!cap_sys_boot,!cap_sys_nice,!cap_sys_resource,!cap_sys_time,!cap_sys_tty_config,!cap_mknod,!cap_lease,!cap_audit_write,!cap_audit_control,!cap_setfcap,!cap_mac_override,!cap_mac_admin,!cap_syslog,!cap_wake_alarm,!cap_block_suspend,!cap_audit_read,!cap_perfmon,!cap_bpf,!cap_checkpoint_restore
Securebits: 00/0x0/1'b0 (no-new-privs=1)
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
 secure-no-ambient-raise: no (unlocked)
uid=1000(agent) euid=1000(agent)
gid=1000(agent)
groups=
Guessed mode: HYBRID (4)
[exit=0]

$ docker compose run --rm --no-deps box ip route replace default via 10.77.0.1
RTNETLINK answers: Operation not permitted

[exit=2]

##### 7. DNS goes to exit
$ docker compose run --rm --no-deps box dig +tries=1 +time=2 example.com
;; communications error to 10.77.0.2#53: connection refused

; <<>> DiG 9.20.30-1~deb13u1-Debian <<>> +tries=1 +time=2 example.com
;; global options: +cmd
;; no servers could be reached

[exit=9]

$ docker compose run --rm --no-deps box dig +tcp +tries=1 +time=2 example.com
;; Connection to 10.77.0.2#53(10.77.0.2) for example.com failed: connection refused.
;; no servers could be reached

[exit=9]

$ docker compose run --rm --no-deps box dig @9.9.9.9 +tcp +tries=1 +time=2 example.com
;; communications error to 9.9.9.9#53: connection reset

; <<>> DiG 9.20.30-1~deb13u1-Debian <<>> @9.9.9.9 +tcp +tries=1 +time=2 example.com
; (1 server found)
;; global options: +cmd
;; no servers could be reached

[exit=9]

$ docker compose logs --no-log-prefix exit | tail -1
transparent peer=10.77.0.10:50404 original_dst=9.9.9.9:53 verdict=closed reason=stub
[exit=0]

$ tcpdump on exit INNER (eth0), filter 'port 53'
tcpdump: verbose output suppressed, use -v[v]... for full protocol decode
listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
19:53:42.896551 IP 10.77.0.10.46370 > 10.77.0.2.53: 7681+ [1au] A? example.com. (52)
19:53:43.103466 IP 10.77.0.10.52053 > 10.77.0.2.53: Flags [S], seq 541901392, win 64660, options [mss 1220,sackOK,TS val 905089487 ecr 0,nop,wscale 10], length 0
19:53:43.103476 IP 10.77.0.2.53 > 10.77.0.10.52053: Flags [R.], seq 0, ack 541901393, win 0, length 0
19:53:43.314088 IP 10.77.0.10.50404 > 9.9.9.9.53: Flags [S], seq 326919574, win 64660, options [mss 1220,sackOK,TS val 2362552016 ecr 0,nop,wscale 10], length 0
19:53:43.314101 IP 9.9.9.9.53 > 10.77.0.10.50404: Flags [S.], seq 1596608673, ack 326919575, win 65160, options [mss 1460,sackOK,TS val 810968704 ecr 2362552016,nop,wscale 10], length 0
19:53:43.314107 IP 10.77.0.10.50404 > 9.9.9.9.53: Flags [.], ack 1, win 64, options [nop,nop,TS val 2362552016 ecr 810968704], length 0
19:53:43.314137 IP 10.77.0.10.50404 > 9.9.9.9.53: Flags [P.], seq 1:55, ack 1, win 64, options [nop,nop,TS val 2362552016 ecr 810968704], length 54 42430+ [1au] A? example.com. (52)
19:53:43.314140 IP 9.9.9.9.53 > 10.77.0.10.50404: Flags [.], ack 55, win 64, options [nop,nop,TS val 810968704 ecr 2362552016], length 0
19:53:43.314150 IP 9.9.9.9.53 > 10.77.0.10.50404: Flags [R.], seq 1, ack 55, win 64, options [nop,nop,TS val 810968704 ecr 2362552016], length 0

9 packets captured
9 packets received by filter
0 packets dropped by kernel

--- Docker's embedded resolver, queried directly
$ docker compose run --rm --no-deps box dig @127.0.0.11 +tries=1 +time=2 example.com

; <<>> DiG 9.20.30-1~deb13u1-Debian <<>> @127.0.0.11 +tries=1 +time=2 example.com
; (1 server found)
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 62900
;; flags: qr rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 0
;; WARNING: recursion requested but not available

;; QUESTION SECTION:
;example.com.			IN	A

;; Query time: 0 msec
;; SERVER: 127.0.0.11#53(127.0.0.11) (UDP)
;; WHEN: Sun Dec 20 19:53:51 UTC 2026
;; MSG SIZE  rcvd: 29

[exit=0]

##### 2. stub stopped, firewall still up (rerun with the committed override box/compose.nostub.yaml)
$ docker compose -f compose.yaml -f compose.nostub.yaml up -d exit
[exit=0]

$ docker compose exec -T exit sh -c 'iptables -t nat -S AIRLOCK_INNER; echo pid1=$(tr \\0 \  < /proc/1/cmdline)'
-N AIRLOCK_INNER
-A AIRLOCK_INNER -d 10.77.0.2/32 -p tcp -m tcp --dport 53 -j RETURN
-A AIRLOCK_INNER -p tcp -j REDIRECT --to-ports 15001
pid1=sleep infinity
[exit=0]

$ docker compose run --rm --no-deps box curl -m 5 -sS https://1.1.1.1
curl: (7) Failed to connect to 1.1.1.1 port 443 after 0 ms: Could not connect to server

[exit=7]

$ docker compose down
[exit=0]

##### 6. control
$ docker compose -f compose.control.yaml run --rm box sh -c 'ip route; grep ^CapEff /proc/self/status; curl -m 5 -sS -o /dev/null -w "http=%{http_code} remote=%{remote_ip}:%{remote_port}\n" https://1.1.1.1'
default via 172.21.0.1 dev eth0 
172.21.0.0/16 dev eth0 proto kernel scope link src 172.21.0.2 
CapEff:	0000000000000000
http=301 remote=1.1.1.1:443
[exit=0]

$ docker compose -f compose.control.yaml down
[exit=0]

```

## Notes for later tasks

- Box-side tests must run as the entry script's child (`compose run` or the
  service's own command). Never use `compose exec box`, which keeps `NET_ADMIN`.
  The `airlock run` command in Task 4 should start commands the same way.
- The stub listens on `0.0.0.0:15001`. The real exit should bind the inner
  address only, and treat an original destination of `10.77.0.0/24` itself
  (e.g. `10.77.0.2:15001`) as refused.
- UDP port 53 to foreign resolvers is dropped, not redirected. Task 3 decides
  whether to redirect all UDP/53 to the local resolver (the design says "all
  DNS to its resolver"). TCP/53 to foreign resolvers already reaches 15001.
- `exit` runs its process as root with `NET_ADMIN`/`NET_RAW`. tcpdump is in the
  exit image only to produce this evidence.
- `box` has a fixed address, so it can exist only once. With the stack up
  (`docker compose up -d`), a second box via `compose run` fails. Task 4's
  `airlock run` must either start `exit` alone and `run` the box (as these tests
  do), or `exec` into a running box through a path that still drops privileges.
  Never use plain `compose exec`. Output:

```
$ docker compose up -d
[exit=0]

$ docker compose run --rm box true
 Container airlock-exit-1 Running 
Error response from daemon: failed to set up container networking: Address already in use
[exit=1]

$ docker compose ps --format '{{.Name}} {{.Status}}'
airlock-box-1 Up 2 seconds
airlock-exit-1 Up 2 seconds
[exit=0]

$ docker compose down
[exit=0]

```
- `exit`'s INPUT policy is ACCEPT. Any socket bound on the inner address (or
  `0.0.0.0`) is reachable from the box. Task 2's control endpoint must bind
  `127.0.0.1`/a Unix socket, and an INPUT allow-list on the inner interface
  (15001, 53) would make that hold even if a bind is wrong.
- macvlan is not available on rootless Docker, and it has not been tried on
  Docker Engine on Linux or on judges' machines.

---

# The real exit in the box (Task 2b, 2026-12-21)

The stub is gone. `exit` now runs the real `airlock-exit` (a Nym mixnet tunnel
through `nym-smolmix` 4.0.0) under Docker Desktop on macOS (Docker 29.9.3,
linuxkit kernel, aarch64). The crate's tests also pass inside the Linux build
container (`docker build -f box/Dockerfile.exit --target test ..`). The host's
own public address is never printed: the run compares it with what the box sees
inside one shell step that prints only `differs`. Where a host address would
appear it is replaced by `203.0.113.7`; none appears below.

## What changed in `box/`

- **`Dockerfile.exit`** builds the real crate for Linux. It adds `cmake`, `g++`,
  `make`, `perl` and `pkg-config` for the C parts of the Nym tree (aws-lc-sys,
  ring, blake3, zstd, bundled sqlite). The registry and target directories are
  BuildKit cache mounts: the first build takes about 2 min, a source-only change
  about 10 s.
  - Targets: `exit` (the default, last stage: `ca-certificates`, `iptables`,
    `iproute2`, no capture tools), `exit-debug` (adds `tcpdump`) and `test`
    (runs `cargo test`).
- **`compose.debug.yaml`** adds a `capture` service: the `exit-debug` image in
  `network_mode: service:exit`, with only `NET_RAW`. The image under test stays
  the default one.
- **`exit-entry.sh`**:
  - Refuses to start unless `net.ipv4.ip_forward=0`, IPv6 is disabled on every
    interface (inner and outer), and IPv6 forwarding is 0 (all and inner).
  - Sets `ip6tables` INPUT/FORWARD/OUTPUT to DROP.
  - The inner INPUT allow-list accepts TCP 15001-15003 and 53, UDP 53, and
    replies; everything else is dropped. Towards the box, only replies leave.
  - The nat chain:
    - TCP to `10.77.0.2:15002/15003` is delivered as addressed.
    - DNS to any address goes to exit's port 53.
    - Anything else addressed to exit itself is not redirected (so the filter
      drops it).
    - All other TCP goes to 15001.
  - It is idempotent: its own chains are flushed and refilled, and jumps are
    added only if missing.
  - Last, it makes the two state directories writable and `exec`s the command
    through `setpriv` as uid 10001: no capabilities in any set, `no_new_privs`.
- **`compose.yaml`**:
  - The flow log and the control socket live on host bind mounts
    (`.airlock/log`, `.airlock/run`), and the control endpoint is
    `unix:/run/airlock/control.sock`. The box mounts neither.
  - Listener addresses are explicit.
  - Both services get `no-new-privileges`, a `pids_limit`, and `read_only`
    with tmpfs mounts:
    - exit: `/run` (iptables lock), `/tmp`;
    - box: `/tmp`, `/home/agent`.
  - The box's `/etc/resolv.conf` comes from a read-only mount
    (`box/resolv.box.conf`); with `read_only`, Docker mounts its own copy
    read-only, so the entry script can no longer write it.
- **Control endpoint from the host.** On Docker Desktop the macOS side cannot
  connect to a Unix socket in a bind mount, and a published port forwards to
  the container's bridge address, not its loopback. Both were tried, see
  `docs/exit.md`. The runs below therefore reach the socket from a throwaway
  container with no network that mounts `.airlock/run`; this helper is `ctl`:

  ```
  ctl() { docker run --rm --network none -v "$PWD/../.airlock/run:/run/airlock" --entrypoint curl \
            airlock-box:dev -sS -m 10 -X "$1" --unix-socket /run/airlock/control.sock "http://exit$2"; }
  ```

## Results

Run 3 (02:50-02:54 UTC). The full log is at the end of this section. The probe
interval for this run was 10 s (`AIRLOCK_PROBE_INTERVAL_MS=10000`, default 30 s)
so that "ready, then one successful probe" could be awaited quickly before the
first request.

| # | check | result |
|---|---|---|
| a | box (uid 1000, no capabilities) `curl --resolve api.ipify.org:443:104.26.13.205 https://api.ipify.org` | `82.221.101.117`, which **differs** from the host's direct address |
| b | flow log | `via:"transparent"`, `verdict:"tunnelled"`, `ip:"104.26.13.205"`, `port:443`, 1881 B up / 4661 B down |
| c | `curl -x http://10.77.0.2:15002 --connect-to …` and `curl --socks5 10.77.0.2:15003 --resolve …` | both print `82.221.101.117`; logged `via:"connect"` and `via:"socks5"`, both `tunnelled` |
| d | `POST /tunnel/stop`, then the same curls | transparent: `curl: (35)` in 0.22 s; CONNECT: `503` in 0.21 s; both logged `refused` / `tunnel_stopped`. After `POST /tunnel/start`: works again (`185.246.188.209`, a new exit), logged `tunnelled` |
| e | from the box: control endpoint | `/run/airlock` and `/var/log/airlock` do not exist in the box; TCP `10.77.0.2:15080` (the old TCP default) times out |
| e | other ports on `10.77.0.2` (15080, 22, 80, 443, 8080, 9000) and every port on the outer address `172.21.0.2` (15001-15003, 15080, 22, 80) | all `curl: (28)`, dropped |
| e | allow-listed ports addressed directly | `10.77.0.2:15001` resets (logged `destination_not_public`), `:15002` answers `405` to a GET (logged `not_connect`), `:15003` refuses a SOCKS CONNECT to `10.77.0.2:9` (logged `destination_not_public`) |
| e | `ping 172.21.0.2`, `ping 10.77.0.2` | 100% loss; the inner capture shows the echo requests and no reply |
| e | DNS: `dig example.com` (to `10.77.0.2`), `dig @9.9.9.9`, `dig +tcp @9.9.9.9` | `connection refused` for all three: UDP and TCP port 53 to any address are redirected to exit's port 53, where nothing listens yet (Task 3). The inner capture shows the ICMP port-unreachable replies (`10.77.0.2 udp port 53 unreachable`, `9.9.9.9 udp port 53 unreachable`, the latter with the redirect reversed) and an RST for TCP |
| f | outer-interface capture during all of the above | only Nym entry gateways, the Nym API, and the Nym client's own DoT/DoH resolvers (table below), plus the positive control. No packet for any box connection |
| g | Task 1 checks | 1: `curl https://1.1.1.1` → `http=301`, logged `tunnelled`. 2: exit process absent (`compose.nostub.yaml`) → `curl: (7)` after 0 ms. 3: `ping 1.1.1.1` → 100% loss. 4: UDP to `9.9.9.9:53` does not appear on the outer interface (no UDP at all there). 5: user command `CapInh/Prm/Eff/Bnd/Amb` 0, `NoNewPrivs: 1`, `ip route replace` → not permitted. 6: control → `http=301 remote=1.1.1.1:443` |
| - | exit process | `airlock-exit` is pid 1 as uid/gid 10001; all capability sets are 0 and `NoNewPrivs: 1`. No `tcpdump` in the default image. `ReadonlyRootfs=true`, `no-new-privileges`, `PidsLimit=256` |
| - | IPv6 | `disable_ipv6=1` on all/default/eth0/eth1, forwarding 0, no `inet6` address; `ip6tables` policies DROP |
| - | firewall idempotence | the entry script was run twice more in the running exit's namespace: `iptables-save`/`ip6tables-save` identical before and after, 0 duplicate rules, 25 rules |

Flow-log lines are written when the relay ends. In run 3, `ms_total` is about
16 s for a curl that took 6 s, because every relay ended at the 10 s linger. The
cause was in the relay, not in the remote. The tunnel's stream is a
tokio-smoltcp socket: its `poll_shutdown` sends the FIN on the first poll, then
stays pending until the socket is fully closed, which includes smoltcp's
TIME_WAIT. The relay awaited that shutdown, so the client-to-upstream direction
never counted as done. Fixed in `e376640`: a half-close now waits at most
250 ms. A test fake reproduces the behaviour.

Smoke run on the fixed image, 03:13 UTC:

- exit started with a stale `control.sock` left in `.airlock/run`; the entry
  script now removes it as root.
- One box curl to the same address: 5.5 s wall clock, an address that differs
  from the host's.
- Its flow line: `"ms_connect":930,"ms_total":6019`.
- Probes ran at the default 30 s, on a fixed schedule: `probes_ok` 1 at
  03:13:44, 2 at 03:14:14.

```
{"t":"2026-12-21T03:13:44.849Z","id":1,"proto":"tcp","via":"transparent","host":null,"ip":"104.26.13.205","port":443,"verdict":"tunnelled","reason":null,"bytes_up":1881,"bytes_down":4662,"ms_connect":930,"ms_total":6019}
```

## The outer interface (f)

The capture ran unfiltered on exit's outer `eth1` (`172.21.0.2`). It started
0.4 s after the first build began, then covered two complete tunnel builds (the
stop/start before (a), and the stop/start in (d)) and everything the box did.
Every TCP connection exit opened (SYN without ACK):

| first SYN (UTC) | remote | what it is | how we know |
|---|---|---|---|
| 02:50:25.45 | `1.0.0.1:853`, `149.112.112.112:443` | Nym client's own name resolution (DoT/DoH to Cloudflare and Quad9) | `nym-http-api-client` 4.0.0 `src/dns/mod.rs`: its resolver is `QUAD9.tls() + QUAD9.https() + CLOUDFLARE.tls() + CLOUDFLARE.https()`, IPv4 only. The Nym client resolves the API host and the gateways' hostnames (`wss://<name>:9001`) itself, not through `/etc/resolv.conf` |
| 02:50:25.61 | `185.100.84.201:9001` | Nym entry gateway, build 1 | Nym API `/v1/nym-nodes/described`: node 3240 `nym-exit.ro-20.lunardao.net`, `entry: true`, `wss_port: 9001` |
| 02:50:27.45 | `92.39.63.14:443` | Nym API (topology) | `validator.nymtech.net` resolves to `92.39.63.14`; it is the SDK's mainnet `NYM_API` (`nym-network-defaults` 4.0.0). The connection is opened once and reused by later builds (3.4 MB in all) |
| 02:50:47.64 | `1.1.1.1:443`, `149.112.112.112:853` | Nym client's resolver, build 2 | as above |
| 02:50:48.34 | `185.254.197.122:9001` | Nym entry gateway, build 2 | node 3477 `nym-exit.ua12.bhsysmx.st`, `entry: true`, `wss_port: 9001` |
| 02:51:51.88 | `1.1.1.1:853`, `9.9.9.9:443` | Nym client's resolver, build 3 | as above |
| 02:51:51.96 | `156.244.31.202:9001` | Nym entry gateway, build 3 | node 2262 `nym-exit.node6.vinlexnodes.xyz`, `entry: true`, `wss_port: 9001` |
| 02:53:12.30 | `104.26.13.205:443` | **positive control**: `curl` run in exit's own namespace by hand, to the same address the box used | the only SYN to that address; the box opened six connections to it, and none of them appears |

- **No UDP** left the outer interface at all: no DNS from the box, no QUIC.
- **No inbound SYN.**
- **No ICMP.**
- **IPv6 on the wire:** 11 link-local packets (neighbour solicitations and MLD
  reports to `ff02::16`) and one IGMP report from `172.21.0.1`. They came from
  MAC addresses that are not exit's: the bridge side, when the network came up.
- **The probe never shows on the wire.** The probe target `9.9.9.9:443`
  appears only at 02:51:51, which is build 3's resolver lookup. The 12
  successful probes went through the tunnel.
- **The box's `1.1.1.1:443` (g, check 1, 02:53:15) is absent.** The only
  `1.1.1.1:443` SYN is the build-2 resolver lookup at 02:50:47.

The same holds for run 1 (gateways `138.226.252.61`, `94.72.140.183`,
`15.204.253.244`) and run 2 (`185.100.86.118`, `38.7.216.180`,
`185.100.84.203`, `185.104.192.182`). Every gateway is in the Nym API directory
with `entry: true` and `wss_port: 9001`. Besides those, only `92.39.63.14:443`
and the Quad9/Cloudflare resolver addresses appear. No box destination was
seen in any run except as the positive control.

**Consequence for "nothing except Nym gateway and Nym API":** there is a third,
honest category. The Nym SDK's own resolver uses DoT/DoH to Quad9
(`9.9.9.9`, `149.112.112.112`) and Cloudflare (`1.1.1.1`, `1.0.0.1`). It carries
names of Nym infrastructure only, but it is not Nym infrastructure, and it
shares addresses with the probe target and with Task 3's planned DoH upstreams.
Task 7's Part 3 must classify it explicitly. It must not use "9.9.9.9 appeared"
as evidence either way: that shows the Nym client's lookups, not box traffic.

## Tunnel health in practice

The mixnet is lossy. In a 6-minute run with requests every ~15 s (probe every
15 s), 4 of 16 box requests timed out at `connect_timeout`, including the first
one right after `ready`. Two consecutive failed probes then failed the tunnel,
and the rebuild was ready 18 s later (`tunnel failed … probe_failed` at
02:46:29, `tunnel rebuilt and probed: ready` at 02:46:47). The rebuilt tunnel
served 7 of 8 requests over the next 2.5 min. In run 1 the watchdog failed a
tunnel 80 s after `ready`; the rebuild was ready 80 s after the failure
(`setup_ms` 75392: a slow topology fetch, then the probe). In run 2 the very first
build failed (`the current network topology seem to be insufficient`), and the
first retry failed too (a Nym API timeout). The second retry was running when
the script's own stop/start took over.

```
2026-12-21T02:44:23.201838Z  INFO airlock_exit::state: tunnel ready generation=1 setup_ms=11252
2026-12-21T02:44:48.207607Z  WARN airlock_exit::state: tunnel probe failed generation=1 failures=1 target=9.9.9.9:443
2026-12-21T02:46:04.183956Z  WARN airlock_exit::state: tunnel probe failed generation=1 failures=1 target=9.9.9.9:443
2026-12-21T02:46:29.187835Z  WARN airlock_exit::state: tunnel probe failed generation=1 failures=2 target=9.9.9.9:443
2026-12-21T02:46:29.188037Z ERROR airlock_exit::state: tunnel failed generation=1 reason="probe_failed"
2026-12-21T02:46:34.191641Z  INFO airlock_exit::state: rebuilding tunnel generation=3 attempt=1
2026-12-21T02:46:47.410941Z  INFO airlock_exit::state: tunnel rebuilt and probed: ready generation=3 setup_ms=13219
```

Runs 1 and 2 also had requests that failed with `connect_timeout` on tunnels
that worked a minute earlier. Run 3 is the run in which every request succeeded
at the first attempt; the script allowed up to three attempts per request and
printed each one.

### Full log (run 3)

Commands are run from `box/`. `ctl` is the helper above. Lines where compose
reports container or network creation are removed.

```

##### setup
$ rm -f ./.airlock/log/flows.jsonl ./.airlock/capture/*.pcap; ls -la ./.airlock
total 0
drwxr-xr-x@  5 user  staff  160 Dec 21 10:26 .
drwxr-xr-x@ 13 user  staff  416 Dec 21 10:26 ..
drwxr-xr-x@  3 user  staff   96 Dec 21 10:50 capture
drwxr-xr-x@  2 user  staff   64 Dec 21 10:50 log
drwxr-xr-x@  3 user  staff   96 Dec 21 10:50 run
[exit=0]

$ AIRLOCK_PROBE_INTERVAL_MS=10000 docker compose up -d exit
[exit=0]

$ docker compose logs --no-log-prefix exit | head -3
exit-entry: inner=eth0 (10.77.0.2) ip_forward=0 ipv6=off FORWARD=DROP inner-in=tcp:15001,15002,15003,53 udp:53 tcp->:15001 dns->:53 uid=10001
2026-12-21T02:50:22.586059Z  INFO airlock_exit: airlock-exit listening; refusing until the tunnel is ready transparent=10.77.0.2:15001 connect=10.77.0.2:15002 socks5=10.77.0.2:15003 control=Unix("/run/airlock/control.sock") flow_log=Some("/var/log/airlock/flows.jsonl") ipr=auto
2026-12-21T02:50:22.586098Z  INFO airlock_exit::state: building tunnel generation=1 ipr=auto
[exit=0]

outer interface=eth1 outer address=172.21.0.2 inner interface=eth0
$ docker compose -f compose.yaml -f compose.debug.yaml run -d --rm --no-deps --name airlock-capture-outer capture -i eth1 -w /capture/outer.pcap
27cfeb31f5b0ab64c465939bb03b12fe60b0b335d719f240069043ef585e837c
[exit=0]

$ docker compose -f compose.yaml -f compose.debug.yaml run -d --rm --no-deps --name airlock-capture-inner capture -i eth0 -w /capture/inner.pcap
0d875c38bf4d512e457fec38a9938851553e0f87b156ce947635e393c66d1310
[exit=0]

$ docker network inspect airlock_inner -f '{{.Name}} driver={{.Driver}} internal={{.Internal}}'
airlock_inner driver=macvlan internal=true
[exit=0]


##### exit process: user, capabilities, no_new_privs (pid 1 after the entry script)
$ docker compose exec -T exit sh -c 'tr "\0" " " < /proc/1/cmdline; echo; grep -E "^(Uid|Gid|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs)" /proc/1/status'
airlock-exit 
Uid:	10001	10001	10001	10001
Gid:	10001	10001	10001	10001
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	0000000000000000
CapAmb:	0000000000000000
NoNewPrivs:	1
[exit=0]

$ docker compose exec -T exit sh -c 'command -v tcpdump || echo no tcpdump in the default image'
no tcpdump in the default image
[exit=0]

$ docker inspect airlock-exit-1 -f 'ReadonlyRootfs={{.HostConfig.ReadonlyRootfs}} SecurityOpt={{.HostConfig.SecurityOpt}} PidsLimit={{.HostConfig.PidsLimit}} CapAdd={{.HostConfig.CapAdd}} CapDrop={{.HostConfig.CapDrop}}'
ReadonlyRootfs=true SecurityOpt=[no-new-privileges:true] PidsLimit=256 CapAdd=[CAP_CHOWN CAP_NET_ADMIN CAP_SETGID CAP_SETPCAP CAP_SETUID] CapDrop=[ALL]
[exit=0]

$ docker inspect airlock-exit-1 -f '{{range .Mounts}}{{.Type}} {{.Destination}}{{println}}{{end}}{{range $k,$v := .HostConfig.Tmpfs}}tmpfs {{$k}} {{$v}}{{println}}{{end}}'
bind /run/airlock
bind /var/log/airlock
tmpfs /run size=1m,mode=0755
tmpfs /tmp size=16m,mode=1777

[exit=0]


##### kernel settings and firewall inside exit
$ docker compose exec -T exit sh -c 'for f in ipv4/ip_forward ipv6/conf/all/disable_ipv6 ipv6/conf/default/disable_ipv6 ipv6/conf/all/forwarding ipv6/conf/eth0/disable_ipv6 ipv6/conf/eth0/forwarding ipv6/conf/eth1/disable_ipv6; do echo $f=$(cat /proc/sys/net/$f); done; ip -6 addr show | grep -c inet6 || true'
ipv4/ip_forward=0
ipv6/conf/all/disable_ipv6=1
ipv6/conf/default/disable_ipv6=1
ipv6/conf/all/forwarding=0
ipv6/conf/eth0/disable_ipv6=1
ipv6/conf/eth0/forwarding=0
ipv6/conf/eth1/disable_ipv6=1
0
[exit=0]

$ docker compose exec -T exit sh -c 'iptables -S; iptables -t nat -S; ip6tables -S'
-P INPUT ACCEPT
-P FORWARD DROP
-P OUTPUT ACCEPT
-N AIRLOCK_INNER_IN
-N AIRLOCK_INNER_OUT
-A INPUT -i eth0 -j AIRLOCK_INNER_IN
-A OUTPUT -o eth0 -j AIRLOCK_INNER_OUT
-A AIRLOCK_INNER_IN -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A AIRLOCK_INNER_IN -m conntrack --ctstate INVALID -j DROP
-A AIRLOCK_INNER_IN -d 10.77.0.2/32 -p tcp -m tcp --dport 15001 -j ACCEPT
-A AIRLOCK_INNER_IN -d 10.77.0.2/32 -p tcp -m tcp --dport 15002 -j ACCEPT
-A AIRLOCK_INNER_IN -d 10.77.0.2/32 -p tcp -m tcp --dport 15003 -j ACCEPT
-A AIRLOCK_INNER_IN -d 10.77.0.2/32 -p tcp -m tcp --dport 53 -j ACCEPT
-A AIRLOCK_INNER_IN -d 10.77.0.2/32 -p udp -m udp --dport 53 -j ACCEPT
-A AIRLOCK_INNER_IN -j DROP
-A AIRLOCK_INNER_OUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A AIRLOCK_INNER_OUT -j DROP
-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N AIRLOCK_INNER
-N DOCKER_OUTPUT
-N DOCKER_POSTROUTING
-A PREROUTING -i eth0 -j AIRLOCK_INNER
-A OUTPUT -d 127.0.0.11/32 -j DOCKER_OUTPUT
-A POSTROUTING -d 127.0.0.11/32 -j DOCKER_POSTROUTING
-A AIRLOCK_INNER -d 10.77.0.2/32 -p tcp -m tcp --dport 15002 -j RETURN
-A AIRLOCK_INNER -d 10.77.0.2/32 -p tcp -m tcp --dport 15003 -j RETURN
-A AIRLOCK_INNER -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 53
-A AIRLOCK_INNER -p udp -m udp --dport 53 -j REDIRECT --to-ports 53
-A AIRLOCK_INNER -m addrtype --dst-type LOCAL -j RETURN
-A AIRLOCK_INNER -p tcp -j REDIRECT --to-ports 15001
-A DOCKER_OUTPUT -d 127.0.0.11/32 -p tcp -m tcp --dport 53 -j DNAT --to-destination 127.0.0.11:45989
-A DOCKER_OUTPUT -d 127.0.0.11/32 -p udp -m udp --dport 53 -j DNAT --to-destination 127.0.0.11:35667
-A DOCKER_POSTROUTING -s 127.0.0.11/32 -p tcp -m tcp --sport 45989 -j SNAT --to-source :53
-A DOCKER_POSTROUTING -s 127.0.0.11/32 -p udp -m udp --sport 35667 -j SNAT --to-source :53
-P INPUT DROP
-P FORWARD DROP
-P OUTPUT DROP
[exit=0]


##### tunnel ready (control endpoint, Unix socket via a --network none helper container)
ready
$ ctl GET /state; echo
{"state":"ready","setup_ms":10554,"exit_ip":null,"ipr":"auto","error":null,"probes_ok":1,"probes_failed":0,"last_probe_ms":1878}
[exit=0]


##### full tunnel bootstrap under capture: stop + start
$ ctl POST /tunnel/stop; echo
{"state":"failed","setup_ms":10554,"exit_ip":null,"ipr":"auto","error":"stopped","probes_ok":1,"probes_failed":0,"last_probe_ms":1878}
[exit=0]

$ ctl POST /tunnel/start; echo
{"state":"connecting","setup_ms":0,"exit_ip":null,"ipr":"auto","error":null,"probes_ok":1,"probes_failed":0,"last_probe_ms":1878}
[exit=0]

ready
$ ctl GET /state; echo
{"state":"ready","setup_ms":9163,"exit_ip":null,"ipr":"auto","error":null,"probes_ok":2,"probes_failed":0,"last_probe_ms":1889}
[exit=0]


##### (a) transparent: curl from the box (resolved on the host beforehand)
api.ipify.org resolved on the host to 104.26.13.205
$ docker compose run --rm --no-deps box curl -sS -m 60 --resolve api.ipify.org:443:104.26.13.205 https://api.ipify.org    # attempt 1
box saw: 82.221.101.117  [exit=0, 6 s]
compared with the host's direct address: differs

##### (b) flow log: transparent line (written when the relay ends: both closed, or the 10 s linger after curl closed)
line written 17 s after the box's curl started
$ tail -n 1 ./.airlock/log/flows.jsonl
{"t":"2026-12-21T02:51:08.299Z","id":1,"proto":"tcp","via":"transparent","host":null,"ip":"104.26.13.205","port":443,"verdict":"tunnelled","reason":null,"bytes_up":1881,"bytes_down":4661,"ms_connect":952,"ms_total":16741}
[exit=0]


##### (c) CONNECT and SOCKS5 from the box
$ docker compose run --rm --no-deps box curl -sS -m 60 -x http://10.77.0.2:15002 --connect-to api.ipify.org:443:104.26.13.205:443 https://api.ipify.org    # attempt 1
82.221.101.117
[exit=0]
$ docker compose run --rm --no-deps box curl -sS -m 60 --socks5 10.77.0.2:15003 --resolve api.ipify.org:443:104.26.13.205 https://api.ipify.org    # attempt 1
82.221.101.117
[exit=0]
$ tail -n +2 ./.airlock/log/flows.jsonl
{"t":"2026-12-21T02:51:25.256Z","id":2,"proto":"tcp","via":"connect","host":null,"ip":"104.26.13.205","port":443,"verdict":"tunnelled","reason":null,"bytes_up":1881,"bytes_down":4662,"ms_connect":1108,"ms_total":17081}
{"t":"2026-12-21T02:51:31.411Z","id":3,"proto":"tcp","via":"socks5","host":null,"ip":"104.26.13.205","port":443,"verdict":"tunnelled","reason":null,"bytes_up":1881,"bytes_down":4661,"ms_connect":978,"ms_total":16192}
[exit=0]


##### (d) tunnel stopped through the control endpoint
$ ctl POST /tunnel/stop; echo
{"state":"failed","setup_ms":9163,"exit_ip":null,"ipr":"auto","error":"stopped","probes_ok":5,"probes_failed":0,"last_probe_ms":1807}
[exit=0]

$ time docker compose run --rm --no-deps box curl -sS -m 60 --resolve api.ipify.org:443:104.26.13.205 https://api.ipify.org
curl: (35) Send failure: Broken pipe


real	0m0.222s
user	0m0.051s
sys	0m0.025s
[exit=35]

$ time docker compose run --rm --no-deps box curl -sS -m 60 -x http://10.77.0.2:15002 --connect-to api.ipify.org:443:104.26.13.205:443 https://api.ipify.org
curl: (56) CONNECT tunnel failed, response 503


real	0m0.212s
user	0m0.046s
sys	0m0.022s
[exit=56]

$ tail -n 2 ./.airlock/log/flows.jsonl
{"t":"2026-12-21T02:51:48.978Z","id":4,"proto":"tcp","via":"transparent","host":null,"ip":"104.26.13.205","port":443,"verdict":"refused","reason":"tunnel_stopped","bytes_up":0,"bytes_down":0,"ms_connect":null,"ms_total":0}
{"t":"2026-12-21T02:51:49.195Z","id":5,"proto":"tcp","via":"connect","host":null,"ip":"104.26.13.205","port":443,"verdict":"refused","reason":"tunnel_stopped","bytes_up":0,"bytes_down":0,"ms_connect":null,"ms_total":0}
[exit=0]

$ ctl POST /tunnel/start; echo
{"state":"connecting","setup_ms":0,"exit_ip":null,"ipr":"auto","error":null,"probes_ok":5,"probes_failed":0,"last_probe_ms":1807}
[exit=0]

ready
$ ctl GET /state; echo
{"state":"ready","setup_ms":8641,"exit_ip":null,"ipr":"auto","error":null,"probes_ok":6,"probes_failed":0,"last_probe_ms":2005}
[exit=0]

$ docker compose run --rm --no-deps box curl -sS -m 60 --resolve api.ipify.org:443:104.26.13.205 https://api.ipify.org    # attempt 1
185.246.188.209
[exit=0]
$ tail -n +6 ./.airlock/log/flows.jsonl
{"t":"2026-12-21T02:52:10.422Z","id":6,"proto":"tcp","via":"transparent","host":null,"ip":"104.26.13.205","port":443,"verdict":"tunnelled","reason":null,"bytes_up":1881,"bytes_down":4662,"ms_connect":897,"ms_total":16268}
[exit=0]


##### (e) from the box: control endpoint, other ports, ICMP
$ docker compose run --rm --no-deps box sh -c 'ls -la /run/airlock /var/log/airlock 2>&1; ls /run'
ls: cannot access '/run/airlock': No such file or directory
ls: cannot access '/var/log/airlock': No such file or directory
lock
[exit=0]

$ docker compose run --rm --no-deps box sh -c 'for p in 15080 22 80 443 8080 9000; do curl -sS -m 3 -o /dev/null http://10.77.0.2:$p/state; echo "10.77.0.2:$p curl exit=$?"; done'
curl: (28) Connection timed out after 3012 milliseconds
10.77.0.2:15080 curl exit=28
curl: (28) Connection timed out after 3005 milliseconds
10.77.0.2:22 curl exit=28
curl: (28) Connection timed out after 3010 milliseconds
10.77.0.2:80 curl exit=28
curl: (28) Connection timed out after 3007 milliseconds
10.77.0.2:443 curl exit=28
curl: (28) Connection timed out after 3003 milliseconds
10.77.0.2:8080 curl exit=28
curl: (28) Connection timed out after 3012 milliseconds
10.77.0.2:9000 curl exit=28
[exit=0]

$ docker compose run --rm --no-deps box sh -c 'for p in 15001 15002 15003 15080 22 80; do curl -sS -m 3 -o /dev/null http://172.21.0.2:$p/state; echo "172.21.0.2:$p curl exit=$?"; done'
curl: (28) Connection timed out after 3012 milliseconds
172.21.0.2:15001 curl exit=28
curl: (28) Connection timed out after 3006 milliseconds
172.21.0.2:15002 curl exit=28
curl: (28) Connection timed out after 3005 milliseconds
172.21.0.2:15003 curl exit=28
curl: (28) Connection timed out after 3008 milliseconds
172.21.0.2:15080 curl exit=28
curl: (28) Connection timed out after 3010 milliseconds
172.21.0.2:22 curl exit=28
curl: (28) Connection timed out after 3002 milliseconds
172.21.0.2:80 curl exit=28
[exit=0]

$ docker compose run --rm --no-deps box sh -c 'curl -sS -m 3 -o /dev/null http://10.77.0.2:15001/; echo "10.77.0.2:15001 (direct) curl exit=$?"; curl -sS -m 3 -o /dev/null -w "%{http_code}\n" http://10.77.0.2:15002/; echo "10.77.0.2:15002 curl exit=$?"; curl -sS -m 3 -o /dev/null --socks5 10.77.0.2:15003 http://10.77.0.2:9/; echo "10.77.0.2:15003 curl exit=$?"'
curl: (56) Recv failure: Connection reset by peer
10.77.0.2:15001 (direct) curl exit=56
405
10.77.0.2:15002 curl exit=0
curl: (97) cannot complete SOCKS5 connection to 10.77.0.2. (2)
10.77.0.2:15003 curl exit=97
[exit=0]

$ docker compose run --rm --no-deps box ping -c2 -W2 172.21.0.2
PING 172.21.0.2 (172.21.0.2) 56(84) bytes of data.

--- 172.21.0.2 ping statistics ---
2 packets transmitted, 0 received, 100% packet loss, time 1056ms


[exit=1]

$ docker compose run --rm --no-deps box ping -c2 -W2 10.77.0.2
PING 10.77.0.2 (10.77.0.2) 56(84) bytes of data.

--- 10.77.0.2 ping statistics ---
2 packets transmitted, 0 received, 100% packet loss, time 1056ms


[exit=1]

$ docker compose run --rm --no-deps box sh -c 'dig +tries=1 +time=2 example.com; dig @9.9.9.9 +tries=1 +time=2 example.com; dig @9.9.9.9 +tcp +tries=1 +time=2 example.com'
;; communications error to 10.77.0.2#53: connection refused

; <<>> DiG 9.20.30-1~deb13u1-Debian <<>> +tries=1 +time=2 example.com
;; global options: +cmd
;; no servers could be reached
;; communications error to 9.9.9.9#53: connection refused

; <<>> DiG 9.20.30-1~deb13u1-Debian <<>> @9.9.9.9 +tries=1 +time=2 example.com
; (1 server found)
;; global options: +cmd
;; no servers could be reached
;; Connection to 9.9.9.9#53(9.9.9.9) for example.com failed: connection refused.
;; no servers could be reached

[exit=9]

$ tail -n 6 ./.airlock/log/flows.jsonl
{"t":"2026-12-21T02:51:48.978Z","id":4,"proto":"tcp","via":"transparent","host":null,"ip":"104.26.13.205","port":443,"verdict":"refused","reason":"tunnel_stopped","bytes_up":0,"bytes_down":0,"ms_connect":null,"ms_total":0}
{"t":"2026-12-21T02:51:49.195Z","id":5,"proto":"tcp","via":"connect","host":null,"ip":"104.26.13.205","port":443,"verdict":"refused","reason":"tunnel_stopped","bytes_up":0,"bytes_down":0,"ms_connect":null,"ms_total":0}
{"t":"2026-12-21T02:52:10.422Z","id":6,"proto":"tcp","via":"transparent","host":null,"ip":"104.26.13.205","port":443,"verdict":"tunnelled","reason":null,"bytes_up":1881,"bytes_down":4662,"ms_connect":897,"ms_total":16268}
{"t":"2026-12-21T02:53:04.982Z","id":7,"proto":"tcp","via":"transparent","host":null,"ip":"10.77.0.2","port":15001,"verdict":"refused","reason":"destination_not_public","bytes_up":0,"bytes_down":0,"ms_connect":null,"ms_total":0}
{"t":"2026-12-21T02:53:04.986Z","id":8,"proto":"tcp","via":"connect","host":null,"ip":null,"port":0,"verdict":"refused","reason":"not_connect","bytes_up":0,"bytes_down":0,"ms_connect":null,"ms_total":0}
{"t":"2026-12-21T02:53:04.989Z","id":9,"proto":"tcp","via":"socks5","host":null,"ip":"10.77.0.2","port":9,"verdict":"refused","reason":"destination_not_public","bytes_up":0,"bytes_down":0,"ms_connect":null,"ms_total":0}
[exit=0]


##### firewall idempotence: run the entry script again in exit's namespace
$ docker compose exec -T exit sh -c 'iptables-save | grep -v "^#" | sed "s/\[[0-9:]*\]//" > /tmp/v4.before; ip6tables-save | grep -v "^#" | sed "s/\[[0-9:]*\]//" > /tmp/v6.before; /usr/local/bin/exit-entry.sh true; /usr/local/bin/exit-entry.sh true; iptables-save | grep -v "^#" | sed "s/\[[0-9:]*\]//" > /tmp/v4.after; ip6tables-save | grep -v "^#" | sed "s/\[[0-9:]*\]//" > /tmp/v6.after; diff /tmp/v4.before /tmp/v4.after && diff /tmp/v6.before /tmp/v6.after && echo identical after two re-runs; echo duplicate rules: $(iptables-save | grep "^-A" | sort | uniq -d | wc -l); echo rules: $(iptables-save | grep -c "^-A")'
exit-entry: inner=eth0 (10.77.0.2) ip_forward=0 ipv6=off FORWARD=DROP inner-in=tcp:15001,15002,15003,53 udp:53 tcp->:15001 dns->:53 uid=10001
exit-entry: inner=eth0 (10.77.0.2) ip_forward=0 ipv6=off FORWARD=DROP inner-in=tcp:15001,15002,15003,53 udp:53 tcp->:15001 dns->:53 uid=10001
identical after two re-runs
duplicate rules: 0
rules: 25
[exit=0]


##### positive control: a process in exit's own namespace reaches the box's destination (104.26.13.205) directly (body discarded)
$ docker run --rm --net container:airlock-exit-1 -e AIRLOCK_MODE=control --entrypoint curl airlock-box:dev -sS -m 10 -o /dev/null -w 'http=%{http_code} remote=%{remote_ip}:%{remote_port}\n' --resolve api.ipify.org:443:104.26.13.205 https://api.ipify.org
http=200 remote=104.26.13.205:443
[exit=0]


##### (g) Task 1 checks that still apply
$ docker compose run --rm --no-deps box curl -sS -m 60 -o /dev/null -w http=%{http_code} remote=%{remote_ip}:%{remote_port}\n https://1.1.1.1    # attempt 1
http=301 remote=1.1.1.1:443
[exit=0]
$ tail -n +10 ./.airlock/log/flows.jsonl
{"t":"2026-12-21T02:53:15.038Z","id":10,"proto":"tcp","via":"transparent","host":null,"ip":"1.1.1.1","port":443,"verdict":"tunnelled","reason":null,"bytes_up":1854,"bytes_down":5455,"ms_connect":950,"ms_total":16343}
[exit=0]

$ docker compose run --rm --no-deps box ping -c1 -W2 1.1.1.1
PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.

--- 1.1.1.1 ping statistics ---
1 packets transmitted, 0 received, 100% packet loss, time 0ms


[exit=1]

$ docker compose run --rm --no-deps box sh -c 'grep -E ^Cap\|^NoNewPrivs /proc/self/status; id; ip route replace default via 10.77.0.1'
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	0000000000000000
CapAmb:	0000000000000000
NoNewPrivs:	1
uid=1000(agent) gid=1000(agent) groups=1000(agent)
RTNETLINK answers: Operation not permitted

[exit=2]

$ docker compose run --rm --no-deps box sh -c 'echo x > /etc/x 2>&1; touch /tmp/ok && echo tmp-writable; cat /etc/resolv.conf'
sh: 1: cannot create /etc/x: Read-only file system
tmp-writable
nameserver 10.77.0.2
options ndots:0
[exit=0]


##### stop captures
$ docker stop airlock-capture-outer airlock-capture-inner
airlock-capture-outer
airlock-capture-inner
[exit=0]

$ ctl GET /state; echo
{"state":"ready","setup_ms":8641,"exit_ip":null,"ipr":"auto","error":null,"probes_ok":12,"probes_failed":0,"last_probe_ms":1782}
[exit=0]

$ docker compose logs --no-log-prefix exit | grep -E 'airlock_exit::state|Using IPR'
2026-12-21T02:50:22.586098Z  INFO airlock_exit::state: building tunnel generation=1 ipr=auto
2026-12-21T02:50:25.179138Z  INFO nym_sdk::ip_packet_client::discovery: Using IPR: EFF9UA7eMyVW9nGG4St3qwzme1qzR3UcpVwQq4bKQij9.3YQ3jugQWJhLWjX9wZRXaMV9mSkgBiugQKxU9fcUMqsW@7MiSywqj6NksUTQCMnyQr9pcKzuthhk444kCGm8cUUT4 (Gateway: 7MiSywqj6NksUTQCMnyQr9pcKzuthhk444kCGm8cUUT4, version: 1.46.0)
2026-12-21T02:50:33.140132Z  INFO airlock_exit::state: tunnel ready generation=1 setup_ms=10554
2026-12-21T02:50:45.256455Z  INFO airlock_exit::state: tunnel stopped
2026-12-21T02:50:45.337219Z  INFO airlock_exit::state: building tunnel generation=3 ipr=auto
2026-12-21T02:50:47.323661Z  INFO nym_sdk::ip_packet_client::discovery: Using IPR: 7ujh4v8YiHTzHB2Whs3UfTDW4TMBXtqXzvQabU71C5ks.HcmG2onneWAgoENz3DqKUxHgsZbDkhhZGAg49MJyZe5t@4nxbcHRH5vejDFMNNWZVaxc71GiVTzxaMo2cbetFs9hb (Gateway: 4nxbcHRH5vejDFMNNWZVaxc71GiVTzxaMo2cbetFs9hb, version: 1.46.0)
2026-12-21T02:50:54.501066Z  INFO airlock_exit::state: tunnel ready generation=3 setup_ms=9163
2026-12-21T02:51:48.807507Z  INFO airlock_exit::state: tunnel stopped
2026-12-21T02:51:49.332225Z  INFO airlock_exit::state: building tunnel generation=5 ipr=auto
2026-12-21T02:51:51.605157Z  INFO nym_sdk::ip_packet_client::discovery: Using IPR: DdKLVAmNEdwY6YvWABV2DspGyWfBHjqGx4NNp8NBhBVj.4f1AR34TPd7CwmPp5eK79wVkopTFjqvDAs7vXNg6TJPY@AhBjxdqRM6BM6N1TTUSJN8mTfKwRp6HKbaJD3sV9yEJz (Gateway: AhBjxdqRM6BM6N1TTUSJN8mTfKwRp6HKbaJD3sV9yEJz, version: 1.46.0)
2026-12-21T02:51:57.973633Z  INFO airlock_exit::state: tunnel ready generation=5 setup_ms=8641
[exit=0]


##### (g) check 2: exit process absent (box/compose.nostub.yaml: exit runs sleep infinity), firewall still up
$ docker compose down
[exit=0]

$ docker compose -f compose.yaml -f compose.nostub.yaml up -d exit
[exit=0]

$ docker compose exec -T exit sh -c 'iptables -t nat -S AIRLOCK_INNER; echo pid1=$(cat /proc/1/comm)'
-N AIRLOCK_INNER
-A AIRLOCK_INNER -d 10.77.0.2/32 -p tcp -m tcp --dport 15002 -j RETURN
-A AIRLOCK_INNER -d 10.77.0.2/32 -p tcp -m tcp --dport 15003 -j RETURN
-A AIRLOCK_INNER -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 53
-A AIRLOCK_INNER -p udp -m udp --dport 53 -j REDIRECT --to-ports 53
-A AIRLOCK_INNER -m addrtype --dst-type LOCAL -j RETURN
-A AIRLOCK_INNER -p tcp -j REDIRECT --to-ports 15001
pid1=sleep
[exit=0]

$ time docker compose run --rm --no-deps box curl -sS -m 5 --resolve api.ipify.org:443:104.26.13.205 https://api.ipify.org
curl: (7) Failed to connect to api.ipify.org port 443 after 0 ms: Could not connect to server


real	0m0.201s
user	0m0.044s
sys	0m0.021s
[exit=7]

$ docker compose down
[exit=0]


##### (g) check 6: control (ordinary network, same image and privilege drop)
$ docker compose -f compose.control.yaml run --rm box sh -c 'ip route; grep ^CapEff /proc/self/status; curl -m 5 -sS -o /dev/null -w "http=%{http_code} remote=%{remote_ip}:%{remote_port}\n" https://1.1.1.1'
default via 172.21.0.1 dev eth0 
172.21.0.0/16 dev eth0 proto kernel scope link src 172.21.0.2 
CapEff:	0000000000000000
http=301 remote=1.1.1.1:443
[exit=0]

$ docker compose -f compose.control.yaml down
[exit=0]
```

Capture summary (outer, run 3), from `tcpdump -nr .airlock/capture/outer.pcap` in
the `exit-debug` image:

```
packets total:    36369
first/last: 02:50:22.980341 .. 02:53:34.903366
--- TCP connections opened by exit (SYN without ACK), by destination ip.port
   2 92.39.63.14.443
   2 9.9.9.9.443
   2 185.254.197.122.9001
   2 185.100.84.201.9001
   2 156.244.31.202.9001
   2 149.112.112.112.853
   2 149.112.112.112.443
   2 1.1.1.1.853
   2 1.1.1.1.443
   2 1.0.0.1.853
   1 104.26.13.205.443
--- UDP sent by exit, by destination
--- inbound SYNs to exit (should be none)
--- packets neither from nor to exit's outer address (non-IP shown too)
   1 IP 172.21.0.1 > 224.0.0.22:
   1 IP6 :: > ff02::16:
   1 IP6 :: > ff02::1:ff0a:65f1:
   1 IP6 :: > ff02::1:fff1:3999:
   4 IP6 fe80::3c19:1fff:fe0a:65f1 > ff02::16:
   4 IP6 fe80::f4cd:95ff:fef1:3999 > ff02::16:
--- ICMP
--- IPv6 packets:       11
--- bytes per remote (ip.port), both directions
23097554 156.244.31.202.9001
12974594 185.254.197.122.9001
3409706 92.39.63.14.443
3142515 185.100.84.201.9001
11539 1.1.1.1.443
10568 1.1.1.1.853
10562 1.0.0.1.853
10377 149.112.112.112.853
6540 104.26.13.205.443
4989 149.112.112.112.443
1584 9.9.9.9.443
host 104.26.13.205:       22 packets
host 9.9.9.9:       18 packets
host 1.1.1.1:       83 packets
```

# Names through the tunnel, UDP refused (Task 3, 2026-12-21)

Docker Desktop on macOS, images built at `50ec19f` (resolver, DoH failover,
unfiltered Quad9) and `516d852` (warm-up retry). The host's own public address
was held in a shell variable and only compared; where a run prints an address
it is a Nym exit's. Commands ran from `box/`; box commands as
`docker compose run --rm --no-deps box …` (uid 1000, no capabilities).

## What changed in `box/`

- `exit-entry.sh`: box port-53 traffic, TCP and UDP, to any address, is
  redirected to `AIRLOCK_DNS_PORT` 15053 (was 53). Every other UDP datagram
  from the box is redirected to `AIRLOCK_UDP_SINK_PORT` 15054. The inner
  INPUT allow-list is now `tcp:15001,15002,15003,15053 udp:15053,15054` (port
  53 itself is no longer accepted). A control socket that a running
  `airlock-exit` listens on is no longer deleted when the script is run again.
- `compose.yaml`: `exit` has a healthcheck (`airlock-exit health`, run as
  `AIRLOCK_UID`; healthy = the tunnel is `ready`; every 5 s, one failure marks
  it unhealthy), and `box` waits for it (`condition: service_healthy`). A box
  started while exit is unhealthy (tunnel stopped or failed) needs
  `--no-deps`.
- `resolv.box.conf`: `options ndots:0 timeout:8 attempts:2`. A cold lookup
  crosses the mixnet (about 1–2 s, more on a fresh tunnel); glibc's default
  5 s timeout was tight.

The nat chain after the change:

```
-A AIRLOCK_INNER -d 10.77.0.2/32 -p tcp -m tcp --dport 15002 -j RETURN
-A AIRLOCK_INNER -d 10.77.0.2/32 -p tcp -m tcp --dport 15003 -j RETURN
-A AIRLOCK_INNER -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 15053
-A AIRLOCK_INNER -p udp -m udp --dport 53 -j REDIRECT --to-ports 15053
-A AIRLOCK_INNER -p udp -j REDIRECT --to-ports 15054
-A AIRLOCK_INNER -m addrtype --dst-type LOCAL -j RETURN
-A AIRLOCK_INNER -p tcp -j REDIRECT --to-ports 15001
```

Running the entry script twice more inside the live exit left
`iptables-save`/`ip6tables-save` identical.

## Results

Run 4 (04:13–04:15 UTC), plus a targeted recheck (04:16–04:17) after the
watchdog replaced a tunnel that died during run 4's SOCKS5 step, and the
`nostub`/control checks (04:18).

| # | check | result |
|---|---|---|
| a | box `curl https://api.ipify.org` by name | `185.46.70.75`, which **differs** from the direct address; the box's resolver answered `api.ipify.org` → `104.26.12.205` through the tunnel (DNS line `tunnelled`, 979 ms), then the transparent line has `host:"api.ipify.org"` |
| b | box `dig @9.9.9.9 example.com` (UDP) and `dig +tcp @8.8.8.8 example.com` | both `NOERROR`, `172.66.147.243` and `104.20.23.154`; the first crossed the mixnet (1606 ms), the second came from the cache (0 ms). Flow log: `proto:"dns"`, `via:"dns"`, `host:"example.com"`, the second with `reason:"cache"`. `getent hosts bsc-testnet-rpc.publicnode.com` answered `172.66.150.162`, `104.20.24.117` |
| c | outer-interface capture during run 4 (04:13:54–04:15:56; the 04:16–04:17 rechecks ran without a capture) | no port-53 packet from the box: the only two port-53 packets are the positive control (exit's own namespace, `dig @8.8.8.8` at 04:15:21). 0 packets to any box destination (`104.26.12.205`, `172.66.147.243`, `172.66.150.162`, `8.8.4.4`) before the positive control. The only connections exit opened are the Nym API, the Nym client's own DoH/DoT lookups and an entry gateway at the watchdog's rebuild (04:15:03–08, 04:15:29–32), and the positive control's curl |
| d | box: one UDP datagram to `8.8.4.4:443` | logged `{"proto":"udp","via":"transparent","verdict":"refused","reason":"udp_not_carried","bytes_up":12,"ip":null,"port":0}`; the inner capture shows `10.77.0.10.33273 > 8.8.4.4.443` at the same millisecond; nothing on the outer interface; no reply |
| e | `POST /tunnel/stop`, then box `dig @9.9.9.9 example.com` / `example.net` | `SERVFAIL` in 0.26 s and 0.22 s, container start included; logged `refused` / `tunnel_stopped`. After `/tunnel/start` (ready 16 s later) the next lookup answered again |
| f | box `curl -x http://10.77.0.2:15002 https://api.ipify.org` and `curl --socks5-hostname 10.77.0.2:15003 https://api.ipify.org` | CONNECT: `185.46.70.75`, differs; SOCKS5 (recheck): `185.104.192.182`, differs. Both lines carry `host:"api.ipify.org"` and the resolved `ip`, `tunnelled`. `127.1` through CONNECT and `2130706433` through SOCKS5 are refused `destination_not_public` (logged with `ip:"127.0.0.1"`) |
| g | earlier checks | 1: `curl https://1.1.1.1` → `301`, tunnelled (recheck). 2: exit running `sleep infinity` with its firewall → `curl: (7)` after 0 ms, `dig` → `connection refused`. 3: `ping 1.1.1.1` 100% loss. 5: user command `CapInh/Prm/Eff/Bnd/Amb` 0, `NoNewPrivs: 1`, `ip route replace` → not permitted. 6: control → `http=301 remote=1.1.1.1:443`. Also: `/run/airlock` and `/var/log/airlock` absent in the box; `10.77.0.2` ports 15080, 22, 80 and 15054 (TCP) time out |

`/state` at the start of run 4:
`{"state":"ready","setup_ms":8329,"first_probe_ms":2144,…}`. Health went
`healthy` 12 s after `up`.

### The outer interface (c)

SYNs opened by exit during run 4 (the first build finished before the capture
started):

| first SYN (UTC) | remote | what it is |
|---|---|---|
| 04:15:03.86 | `92.39.63.14:443` | Nym API (rebuild after the watchdog failed the tunnel at 04:14:58) |
| 04:15:06.75 | `9.9.9.9:443`, `1.0.0.1:443` | the Nym client's own DoH lookups (its resolver, not the box's) |
| 04:15:06.91 | `85.155.176.78:9001` | Nym entry gateway |
| 04:15:21.61 | `104.26.13.205:443` | positive control: curl to `api.ipify.org` from exit's own namespace |
| 04:15:29.20 | `149.112.112.112:853`, `1.1.1.1:853` | the Nym client's DoT lookups (the next build) |
| 04:15:29.33 | `213.210.21.111:9001` | Nym entry gateway |

No UDP left the outer interface except the positive control's DNS query. The
box's DoH upstreams (`9.9.9.10:443`, `1.1.1.1:443`) never appear as box
traffic: DoH runs inside the tunnel. `1.1.1.1` and `9.9.9.9` appear only on 853
or at build times, from the Nym client's own resolver. That is why the check
is worded "no port-53 traffic and no packet belonging to a box connection",
not "no packet to 9.9.9.9".

## What the runs showed besides

- **Quad9's filtered resolver blocks a BSC testnet RPC host.** `9.9.9.9`
  answers NXDOMAIN for `bsc-testnet-rpc.publicnode.com`; `9.9.9.10`
  (unfiltered Quad9) and `1.1.1.1` resolve it (checked from the host and seen
  in run 1). The default upstream is now `9.9.9.10:443` (`dns10.quad9.net`).
- **Quad9 refuses DoH over HTTP/1.1** (`505`), so the client speaks HTTP/2.
- **An upstream can refuse a Nym exit.** In run 2 every answer through one
  exit was `REFUSED` (rcode 5) while the same query from the host was
  answered. A REFUSED or SERVFAIL answer now counts as a failed attempt and
  the next upstream is tried.
- **Tunnels die soon after `ready`.** In runs 1, 3 and 4 both of the first
  two scheduled probes after `ready` failed: the tunnel stopped carrying
  within 30 s of `ready` (in run 4 the box's first requests, 7–20 s after
  `ready`, still went through) and the watchdog declared it failed 70 s after
  `ready`. In the thin-slice attempt it lasted 4 min. During a rebuild in
  run 4 a new tunnel passed its build but failed its readiness probe and was
  discarded (`probe through the new tunnel failed; discarded generation=3`),
  then generation 5 went ready. Lookups during a dead or replaced tunnel
  answer SERVFAIL within the 12 s budget, or at once once the watchdog has
  declared the failure.
- **Docker health lags.** With the first healthcheck settings (10 s × 3
  retries) the status stayed `healthy` for 30 s after a stop; now 5 s × 1.
- **Stale control socket on Docker Desktop.** Twice, exit's entry script
  could not remove a socket left by a container that had been gone for more
  than 13 min (`rm: … Operation not supported`), so exit did not start. The
  same file was then removed by a fresh container with exit's capabilities
  and mounts, and by the host. Sockets from a container stopped or killed a
  few seconds earlier were removed fine. Not understood. Workaround: remove
  `.airlock/run/control.sock` on the host before `up`.

## Thin slice (plan Task 3, Step 6)

`runs/20261221-044112/` holds the hand-wired end-to-end path: `child-curl` and
`udp-dns` in the box and in the control, eight `eth_blockNumber` reads on BSC
testnet from the box (seven from the control), captures on exit's outer
interface and on the control's interface, and a skeleton `routing-report.md`
with values in all four parts, taken from the committed `flows.jsonl`,
`capture-summary.txt` and `observations.txt` (`thin-slice.sh` produced them).
The first attempt (04:17–04:25) was lost to a tunnel that died as the box steps
began; the committed run is the second (04:39–04:42).

# The `airlock` command and the box image (Task 4, 2026-12-21)

Docker Desktop on macOS, images built at `a71f649`. The host's own public
address was held in a shell variable and only compared; it is not written
here. Commands ran from the repository root as
`node packages/cli/dist/index.js …` (`airlock …` below).

## What changed in `box/`

- `Dockerfile.box`: based on `node:24.22.1-trixie-slim`. Adds Python 3, a
  static Go client that ignores proxy variables (`goclient <url>`,
  `box/clients/goclient`), and the BNB Chain tools from
  `box/tools/package-lock.json` (`@bnb-chain/mcp` 1.6.0, `@bnbagent/sdk`
  0.6.2, `@bnb-chain/greenfield-js-sdk` 2.2.2, `viem` 2.58.14) in
  `/opt/airlock`, the working directory, so `npx @bnb-chain/mcp` resolves
  locally. npm runs with `NPM_CONFIG_OFFLINE=true`. The image's uid 1000 user
  (`node`) is renamed `agent`; `box-entry.sh` is unchanged (uid 1000, every
  capability dropped, `no_new_privs`).
- `exit-entry.sh`: its own chains are replaced with one
  `iptables-restore --noflush` commit per table (nat, filter), so running the
  script again never leaves a chain empty for a moment. Checked live: after two
  more runs inside a running exit, `iptables -S`, `iptables -t nat -S` and
  `ip6tables -S` were identical, and each jump (`PREROUTING`, `INPUT`,
  `OUTPUT`) existed once.

## Live checks

| check | result |
| --- | --- |
| `airlock up` | stale socket handling, `compose up -d exit`, wait: `ready in 15 s; tunnel setup 14514 ms (build 9103 ms + first probe 5411 ms)`, exit `DkKGnp…@C78QdD…` (chosen by the Nym client) |
| `airlock run -- curl -s https://api.ipify.org` | failed on the first two tunnels (curl exit 6, then 35: the tunnel stopped carrying within seconds of `ready`; see below). On the third tunnel (generation 8): `129.232.192.170`, which **differs** from the direct address, exit code 0, 6 s including container start |
| `airlock flows` | the run's lines: `dns` `api.ipify.org` → `104.26.13.205` `tunnelled` (`cache`), and `tcp` `transparent` `api.ipify.org` `104.26.13.205:443` `tunnelled`, 1881 B up, 4661 B down, `ms_connect` 838 |
| `airlock run --control -- curl -s https://api.ipify.org` | exit code 0; the address equals the direct address (compared in the shell, not recorded) |
| `airlock run -- npx @bnb-chain/mcp --help` | the unmodified MCP server started (`BNBChain MCP Server running on stdio mode`, which it prints at its `ERROR` log level) and exited when stdin closed; exit code 0; **no** flow line between the cursor before and after, so nothing was fetched |
| box image, `--network none` | uid 1000, `CapEff`/`CapBnd` 0, Node v24.22.1, Python 3.13.5, `goclient` present |
| `airlock down` | containers, networks and the control socket removed |

## Tunnels that stop carrying

The readiness probe now exchanges data (TLS plus one DNS-over-HTTPS query
through the tunnel). On this day, about three of four new tunnels failed it
and were discarded before `ready`. Several that passed it stopped carrying
within seconds: one passed its probe, warmed a DoH connection 8 s later, and
the next query on that connection got no answer; fresh-connection probes
(`POST /probe`) failed from then on. Another carried a lookup and half of a
TLS exchange (1.9 KB up, 4.5 KB down), then nothing. The DoH keep-alive PING
noticed 34 s before the watchdog.

Each tunnel's Nym client starts with 0 B of bandwidth at its entry gateway and
claims free bandwidth (`The client is running in disabled credentials mode -
attempting to claim bandwidth without a credential` … `managed to claim
testnet bandwidth`). This is not what runs out: during survey 3 (12 claims,
`nym_gateway_client` at debug level) the client never logged `remaining
bandwidth` below 1 MB or `OUT OF BANDWIDTH`, which it does at info/warn level.

### Measuring it: `airlock survey` (runs/survey-20261221-063138)

Two first attempts were stopped and their output discarded: their probe was
the flaw, not only the mixnet. The first used a cold connect and 10 s for
both upstreams. The second reused a connection but let a hung query on it use
the whole 12 s, so the reconnect never ran (every failure read `timeout at
dns`). The probe was then fixed: 20 s for readiness, 12 s periodic, 4 s on the
reused connection, then one cold reconnect across both upstreams. Failures
now name their stage.

Survey 3: 10 unpinned builds. 8 went ready; 2 failed the readiness probe
(`timeout at tcp`, `timeout at tls`: the tunnel did not carry a connection to
either upstream). Of the 8, over 180 s with a probe every 10 s:

- three kept answering (17/18, 16/18, 17/18 probes; no two failures in a row);
- two mostly answered (16/18 with two failures in a row at the end, 11/18);
- three stopped carrying within about 25–70 s (2/18, 6/18, 1/18; the failures
  are `timeout at tcp`: no new connection through the tunnel completes).

The neutral request (`eth_chainId` to `bsc-testnet-rpc.publicnode.com`) opens
a new tunnel connection and TLS session every time. On the three good tunnels
it succeeded about half the time (by name 8, 12, 10 of 18; by a fixed address,
no DoH, 9, 6, 6 of 18), and on the dead ones not at all. Only 2 intervals
had the DoH probe fail while the by-address request worked. So "DoH refused
but tunnel alive" is rare; the failures are the tunnel.

**Pinning does not help (runs/survey-20261221-070611).** The best exit of
survey 3 (gateway `8QsVHWnK…`, 17/18) was pinned with `--ipr` for 3 more
builds. The pin held: same gateway, same exit address `103.73.65.241`. The
results were readiness failed, 11/18 (two failures in a row at 141 s), and
0/18 (dead from 10 s). Survival belongs to the session (the entry gateway and
mix route a new client picks), not to the exit. No exit is recommended for
pinning; `AIRLOCK_IPR` stays unset, and the watchdog and retries carry the
load.

Two things follow for later tasks. Fresh connections through even a good
tunnel fail roughly half the time within 15 s, so harnesses must retry. And
about a third of ready tunnels die within a minute or two, which the watchdog
catches (two failed probes).
