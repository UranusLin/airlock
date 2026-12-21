#!/bin/bash
# Task 3 Step 6 thin slice, by hand. Prints raw observations; the host's
# direct address is held in $DIRECT and only compared, never printed.
set -u
cd "$(dirname "$0")/../../box"
ST=../.airlock
DC="docker compose"
DCD="docker compose -f compose.yaml -f compose.debug.yaml"
CC="docker compose -f compose.control.yaml"
ctl() { docker run --rm --network none -v "$PWD/$ST/run:/run/airlock" --entrypoint curl airlock-box:dev -sS -m 10 -X "$1" --unix-socket /run/airlock/control.sock "http://exit$2"; echo; }
box() { $DC run --rm --no-deps "$@" 2>/dev/null; }
waitready() { for _w in $(seq 1 80); do ctl GET /state | grep -q '"state":"ready"' && return; sleep 3; done; }
cmp_ip() { if [ -z "$1" ]; then echo none; elif [ "$1" = "$DIRECT" ]; then echo direct; else echo differs; fi; }
td() { $DCD run --rm --no-deps --entrypoint tcpdump capture -Z root -nr "/capture/$1" "${@:2}" 2>/dev/null; }
RPC=https://bsc-testnet-rpc.publicnode.com
BODY='{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}'

DIRECT=$(curl -sS -m 15 https://api.ipify.org); [ -n "$DIRECT" ] || exit 1
echo "== start $(date -u +%FT%TZ)"
$DC down >/dev/null 2>&1; $CC down >/dev/null 2>&1
rm -f $ST/log/flows.jsonl* $ST/capture/*.pcap $ST/run/control.sock
$DC up -d --wait --wait-timeout 300 exit >/dev/null 2>&1
for _w in $(seq 1 80); do $DC logs --no-log-prefix exit 2>/dev/null | grep -q "DoH connection warm" && break; sleep 3; done
echo "== state $(ctl GET /state)"
outer_if=$($DC exec -T exit ip -o -4 addr | awk '$4 !~ /^10\.77\.|^127\./ {print $2}')
$DCD run -d --rm --no-deps --name airlock-cap-outer capture -i "$outer_if" -w /capture/outer.pcap >/dev/null 2>&1
sleep 3
echo "== capture start $(date -u +%FT%TZ)"

echo "== box child-curl"
for i in 1 2 3; do waitready; ip=$(box box sh -c 'curl -sS -m 40 https://api.ipify.org'); echo "attempt $i seen=$(cmp_ip "$ip") exit_addr=${ip:-none}"; [ -n "$ip" ] && break; done
echo "== box udp-dns"
waitready; box box dig @9.9.9.9 example.org +time=8 +tries=2 | grep -E "status:|^example.org"
echo "== box eth_blockNumber x5 (ms)"
for i in 1 2 3 4 5 6 7; do waitready; box box curl -sS -m 40 -o /dev/null -w '%{http_code} %{time_total}\n' -H 'content-type: application/json' --data "$BODY" $RPC; done
box box curl -sS -m 40 -H 'content-type: application/json' --data "$BODY" $RPC; echo
echo "== box state $(ctl GET /state)"
sleep 2
docker stop airlock-cap-outer >/dev/null 2>&1
echo "== capture stop $(date -u +%FT%TZ)"

echo "== control: same attempts, capture in the control's own namespace"
$CC run -d --name airlock-control-1 box sleep 600 >/dev/null 2>&1
docker run -d --rm --name airlock-cap-control --network container:airlock-control-1 --cap-drop ALL --cap-add NET_RAW \
  -v "$PWD/$ST/capture:/capture" --entrypoint tcpdump airlock-exit-debug:dev -Z root -n -p -U -i eth0 -w /capture/control.pcap >/dev/null
sleep 3
cip=$(docker exec -u 1000 airlock-control-1 sh -c 'curl -sS -m 20 https://api.ipify.org'); echo "control child-curl seen=$(cmp_ip "$cip")"
docker exec -u 1000 airlock-control-1 dig @9.9.9.9 example.org +time=5 +tries=1 | grep -E "status:|^example.org"
echo "== control eth_blockNumber x5"
for i in 1 2 3 4 5 6 7; do docker exec -u 1000 airlock-control-1 curl -sS -m 20 -o /dev/null -w '%{http_code} %{time_total}\n' -H 'content-type: application/json' --data "$BODY" $RPC; done
sleep 2
docker stop airlock-cap-control >/dev/null 2>&1
docker rm -f airlock-control-1 >/dev/null 2>&1
$CC down >/dev/null 2>&1

echo "== outer capture: SYNs opened by exit"
td outer.pcap 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' | awk '{print $1, $5}' | sed 's/:$//'
echo "== outer capture: port 53 packets: $(td outer.pcap 'port 53' | wc -l | tr -d ' '); udp packets: $(td outer.pcap udp | wc -l | tr -d ' ')"
for ip in $(grep -h '"verdict":"tunnelled"' $ST/log/flows.jsonl | grep '"proto":"tcp"' | grep -o '"ip":"[0-9.]*"' | cut -d'"' -f4 | sort -u); do
  echo "   box tcp target $ip on outer: $(td outer.pcap "host $ip" | wc -l | tr -d ' ') packets"; done
echo "== control capture: SYNs and port 53"
td control.pcap 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' | awk '{print $1, $5}' | sed 's/:$//'
td control.pcap 'udp port 53' | awk '{print $1, $3, $4, $5}' | head -6
echo "== flow log"
cat $ST/log/flows.jsonl
echo "== exit log (tunnel)"
$DC logs --no-log-prefix exit | grep -E "ready|warm|DoH|failed" | head
$DC down >/dev/null 2>&1
echo "== end $(date -u +%FT%TZ)"
