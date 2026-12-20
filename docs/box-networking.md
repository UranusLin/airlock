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
