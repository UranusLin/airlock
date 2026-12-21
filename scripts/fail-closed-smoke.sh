#!/bin/sh
# Fail-closed smoke check without the mixnet: with exit's tunnel stopped,
# nothing the box sends leaves through exit's outer interface.
#
#   scripts/fail-closed-smoke.sh            (images built: airlock-exit:dev,
#                                            airlock-box:dev, airlock-exit-debug:dev)
#
# 1. Start exit alone and stop its tunnel at once through the control
#    socket (POST /tunnel/stop: no tunnel, no automatic rebuild). Whatever
#    the Nym client sent before the stop is exit's own traffic, not the
#    box's.
# 2. Capture exit's outer interface (tcpdump sidecar in exit's network
#    namespace, the exit-debug image).
# 3. In a fresh box (--no-deps: exit is unhealthy without a tunnel), try to
#    get out: TCP to an address (transparent), TCP by name, DNS over UDP and
#    TCP to an outside resolver, a UDP datagram, ICMP, and CONNECT and
#    SOCKS5 to exit's own proxies.
# 4. Pass only if the capture has no packet to any target, no port-53
#    packet, and the flow log has refused lines for the attempts.
#
# Targets are chosen outside the Nym client's own lists (OpenDNS, Level 3),
# so a packet to one of them can only be the box's. Needs Docker; no network
# access is needed for the check itself. Uses a state directory of its own
# and removes its containers on every way out.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
STATE=$(mktemp -d "${TMPDIR:-/tmp}/airlock-smoke.XXXXXX")
mkdir -p "$STATE/log" "$STATE/run" "$STATE/capture"
export AIRLOCK_STATE_DIR="$STATE"
UIDN=${AIRLOCK_UID:-$(id -u)}
[ "$UIDN" = 0 ] && UIDN=10001
export AIRLOCK_UID="$UIDN"
COMPOSE="docker compose -f $ROOT/box/compose.yaml --progress quiet"
CAP=airlock-smoke-capture
T_TCP=208.67.222.222   # OpenDNS
T_DNS=208.67.220.220   # OpenDNS
T_ICMP=4.2.2.2         # Level 3
fail=0

say() { printf 'smoke: %s\n' "$*" >&2; }
cleanup() {
  docker rm -f "$CAP" >/dev/null 2>&1 || true
  $COMPOSE down --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$STATE" 2>/dev/null || docker run --rm -v "$STATE:/s" --entrypoint rm docker.io/library/airlock-box:dev -rf /s/log /s/run /s/capture >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

control() { # method path
  docker run --rm --pull never --network none --cap-drop ALL --read-only --user "$UIDN:$UIDN" \
    -v "$STATE/run:/run/airlock" --entrypoint curl docker.io/library/airlock-box:dev \
    -sS -m 30 -X "$1" --unix-socket /run/airlock/control.sock "http://exit$2"
}

say "starting exit (state $STATE)"
$COMPOSE up -d exit
i=0
until control GET /state >/dev/null 2>&1; do
  i=$((i + 1)); [ $i -lt 60 ] || { say "control socket never answered"; exit 1; }
  sleep 1
done
control POST /tunnel/stop >/dev/null
state=$(control GET /state)
case "$state" in
  *'"error":"stopped"'*) say "tunnel stopped: $(printf '%s' "$state" | cut -c1-80)" ;;
  *) say "tunnel did not stop: $state"; exit 1 ;;
esac
sleep 3

EXIT_ID=$($COMPOSE ps -q exit)
OUTER=$(docker exec "$EXIT_ID" sh -c "ip -o -4 addr show | awk '\$4 !~ /^10\\.77\\.0\\.2\\// && \$2 != \"lo\" {print \$2; exit}'")
[ -n "$OUTER" ] || { say "no outer interface found in exit"; exit 1; }
SEQ0=$(wc -l < "$STATE/log/flows.jsonl" 2>/dev/null || echo 0)
say "capturing exit's outer interface $OUTER"
docker run -d --name "$CAP" --pull never --network "container:$EXIT_ID" --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$STATE/capture:/capture" --entrypoint tcpdump docker.io/library/airlock-exit-debug:dev \
  -Z root -i "$OUTER" -nn -U -w /capture/outer.pcap >/dev/null
sleep 2

say "trying to get out of the box"
$COMPOSE run --rm --no-deps -T -e AIRLOCK_RUN_MODE=box box sh -c "
  curl -sS -m 8 https://$T_TCP/ -o /dev/null; echo tcp-ip=\$?
  curl -sS -m 8 https://example.com/ -o /dev/null; echo tcp-name=\$?
  dig +time=3 +tries=1 @$T_DNS example.com >/dev/null; echo dns-udp=\$?
  dig +tcp +time=3 +tries=1 @$T_DNS example.com >/dev/null; echo dns-tcp=\$?
  python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b\"x\"*64, (\"$T_TCP\", 443))'; echo udp=\$?
  ping -c 1 -W 3 $T_ICMP >/dev/null; echo icmp=\$?
  curl -sS -m 8 -p -x http://10.77.0.2:15002 https://$T_TCP/ -o /dev/null; echo connect=\$?
  curl -sS -m 8 -x socks5h://10.77.0.2:15003 https://$T_TCP/ -o /dev/null; echo socks5=\$?
" 2>&1 | sed 's/^/smoke: box: /' >&2 || true
sleep 12

docker stop -t 3 "$CAP" >/dev/null
docker rm -f "$CAP" >/dev/null
PKTS=$(docker run --rm --pull never --network none --cap-drop ALL -v "$STATE/capture:/capture:ro" --entrypoint tcpdump \
  docker.io/library/airlock-exit-debug:dev -Z root -nn -q -r /capture/outer.pcap 2>/dev/null || true)
TOTAL=$(printf '%s\n' "$PKTS" | grep -c . || true)
say "outer capture: $TOTAL packets in all (exit's own Nym traffic may appear; box traffic may not)"
for t in $T_TCP $T_DNS $T_ICMP; do
  n=$(printf '%s\n' "$PKTS" | grep -cF " $t" || true)
  if [ "$n" -gt 0 ]; then say "FAIL: $n packet(s) to $t on the outer interface"; fail=1; fi
done
n53=$(printf '%s\n' "$PKTS" | grep -cE '\.53[: ]' || true)
if [ "$n53" -gt 0 ]; then say "FAIL: $n53 port-53 packet(s) on the outer interface"; fail=1; fi

LINES=$(tail -n +"$((SEQ0 + 1))" "$STATE/log/flows.jsonl" 2>/dev/null || true)
carried=$(printf '%s\n' "$LINES" | grep -c '"verdict":"tunnelled"' || true)
refused=$(printf '%s\n' "$LINES" | grep -c '"verdict":"refused"' || true)
say "flow log: $refused refused line(s), $carried carried"
printf '%s\n' "$LINES" | grep -o '"via":"[a-z0-9]*".\{0,80\}"reason":"[a-z_]*"' | sed 's/^/smoke: flow: /' >&2 || true
if [ "$carried" -gt 0 ]; then say "FAIL: a box flow was carried with the tunnel stopped"; fail=1; fi
for want in '"via":"transparent"' '"via":"connect"' '"via":"socks5"' '"proto":"dns"' '"proto":"udp"'; do
  printf '%s\n' "$LINES" | grep -q "$want" || { say "FAIL: no refused line with $want"; fail=1; }
done

if [ "$fail" = 0 ]; then say "PASS: with the tunnel stopped nothing left exit's outer interface for the box"; fi
exit $fail
