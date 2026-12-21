#!/bin/sh
# Entry for the `exit` container: check the kernel settings, install the
# firewall, make the state directories writable, then run the command (default:
# airlock-exit) as an unprivileged user with no capabilities.
#
# Fails closed: any error stops the container. Idempotent: running it again in
# the same network namespace leaves exactly one copy of every rule (own chains
# are replaced in one atomic iptables-restore commit per table; jumps are
# added only if missing).
set -eu

INNER_ADDR=${AIRLOCK_INNER_ADDR:-10.77.0.2}
TRANSPARENT_PORT=${AIRLOCK_TRANSPARENT_PORT:-15001}
CONNECT_PORT=${AIRLOCK_CONNECT_PORT:-15002}
SOCKS_PORT=${AIRLOCK_SOCKS_PORT:-15003}
# DNS from the box, TCP and UDP, to exit or to any outside resolver, is
# redirected here: airlock-exit's resolver, an unprivileged port, so no
# capability is needed to bind it.
DNS_PORT=${AIRLOCK_DNS_PORT:-15053}
# Every other UDP datagram from the box is redirected here: airlock-exit
# logs it (refused, udp_not_carried) and drops it.
UDP_SINK_PORT=${AIRLOCK_UDP_SINK_PORT:-15054}
RUN_UID=${AIRLOCK_UID:-10001}
RUN_GID=${AIRLOCK_GID:-$RUN_UID}
STATE_DIRS="/var/log/airlock /run/airlock"

die() {
  echo "exit-entry: $*" >&2
  exit 1
}

as_user() {
  setpriv --reuid="$RUN_UID" --regid="$RUN_GID" --clear-groups -- "$@"
}

# Find the inner interface by its address; interface order is not stable.
inner_if=$(ip -o -4 addr show | awk -v a="$INNER_ADDR" '{split($4, p, "/"); if (p[1] == a) print $2}')
[ -n "$inner_if" ] || die "no interface has $INNER_ADDR"

# --- kernel settings (set by compose `sysctls`; /proc/sys is read-only here)
# exit never routes box packets.
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ] || die "net.ipv4.ip_forward is not 0"
# IPv6 is off on every interface of exit, inner and outer: the box cannot use
# it, and the Nym client reaches the Nym API and gateways over IPv4 only.
v6=/proc/sys/net/ipv6/conf
[ "$(cat $v6/all/disable_ipv6)" = 1 ] || die "net.ipv6.conf.all.disable_ipv6 is not 1"
[ "$(cat $v6/all/forwarding)" = 0 ] || die "net.ipv6.conf.all.forwarding is not 0"
[ "$(cat "$v6/$inner_if/forwarding")" = 0 ] || die "IPv6 forwarding is on for $inner_if"
for d in "$v6"/*/; do
  i=$(basename "$d")
  case "$i" in all | default) continue ;; esac
  [ "$(cat "$d/disable_ipv6")" = 1 ] || die "IPv6 is enabled on $i"
done

# --- IPv6: nothing in, nothing out, nothing through (belt and braces)
ip6tables -P INPUT DROP
ip6tables -P FORWARD DROP
ip6tables -P OUTPUT DROP

# --- IPv4 nat and filter, each table replaced in one atomic commit
# (iptables-restore --noflush: our own chains are declared, which empties and
# refills them in the same transaction; other chains are left alone). A
# second run of this script therefore never leaves a moment where a chain is
# empty and box packets would fall through to the built-in policies.
#
# nat: what the box's packets are redirected to
#   TCP to exit's CONNECT/SOCKS5 ports: delivered as addressed
#   DNS (TCP and UDP port 53) to any address: exit's own DNS port
#   all other UDP, to any address: the UDP sink (logged, dropped)
#   anything else addressed to exit itself (inner or outer address): not
#     redirected, so the filter below drops it
#   all other TCP: the transparent listener
iptables -P FORWARD DROP
jump_nat=""
iptables -t nat -C PREROUTING -i "$inner_if" -j AIRLOCK_INNER 2>/dev/null \
  || jump_nat="-A PREROUTING -i $inner_if -j AIRLOCK_INNER"
jump_in=""
iptables -C INPUT -i "$inner_if" -j AIRLOCK_INNER_IN 2>/dev/null \
  || jump_in="-I INPUT 1 -i $inner_if -j AIRLOCK_INNER_IN"
jump_out=""
iptables -C OUTPUT -o "$inner_if" -j AIRLOCK_INNER_OUT 2>/dev/null \
  || jump_out="-I OUTPUT 1 -o $inner_if -j AIRLOCK_INNER_OUT"

iptables-restore --noflush <<EOF_RULES
*nat
:AIRLOCK_INNER - [0:0]
-A AIRLOCK_INNER -d $INNER_ADDR -p tcp --dport $CONNECT_PORT -j RETURN
-A AIRLOCK_INNER -d $INNER_ADDR -p tcp --dport $SOCKS_PORT -j RETURN
-A AIRLOCK_INNER -p tcp --dport 53 -j REDIRECT --to-ports $DNS_PORT
-A AIRLOCK_INNER -p udp --dport 53 -j REDIRECT --to-ports $DNS_PORT
-A AIRLOCK_INNER -p udp -j REDIRECT --to-ports $UDP_SINK_PORT
-A AIRLOCK_INNER -m addrtype --dst-type LOCAL -j RETURN
-A AIRLOCK_INNER -p tcp -j REDIRECT --to-ports $TRANSPARENT_PORT
$jump_nat
COMMIT
*filter
:AIRLOCK_INNER_IN - [0:0]
-A AIRLOCK_INNER_IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A AIRLOCK_INNER_IN -m conntrack --ctstate INVALID -j DROP
-A AIRLOCK_INNER_IN -d $INNER_ADDR -p tcp --dport $TRANSPARENT_PORT -j ACCEPT
-A AIRLOCK_INNER_IN -d $INNER_ADDR -p tcp --dport $CONNECT_PORT -j ACCEPT
-A AIRLOCK_INNER_IN -d $INNER_ADDR -p tcp --dport $SOCKS_PORT -j ACCEPT
-A AIRLOCK_INNER_IN -d $INNER_ADDR -p tcp --dport $DNS_PORT -j ACCEPT
-A AIRLOCK_INNER_IN -d $INNER_ADDR -p udp --dport $DNS_PORT -j ACCEPT
-A AIRLOCK_INNER_IN -d $INNER_ADDR -p udp --dport $UDP_SINK_PORT -j ACCEPT
-A AIRLOCK_INNER_IN -j DROP
:AIRLOCK_INNER_OUT - [0:0]
-A AIRLOCK_INNER_OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A AIRLOCK_INNER_OUT -j DROP
$jump_in
$jump_out
COMMIT
EOF_RULES

# --- state directories (volumes): flow log and control socket
# A socket left by an earlier container cannot always be removed by the
# unprivileged user on a bind mount (seen on Docker Desktop); remove it here.
# Only a stale one: if a running airlock-exit listens on it (this script run
# again inside a live exit), it is kept. Listening Unix sockets of this
# network namespace are in /proc/net/unix with their path in column 8.
case "${AIRLOCK_CONTROL:-}" in
  unix:*)
    sock=${AIRLOCK_CONTROL#unix:}
    if [ -S "$sock" ] && awk -v p="$sock" '$8 == p { found = 1 } END { exit !found }' /proc/net/unix; then
      echo "exit-entry: $sock is served by a running airlock-exit; kept" >&2
    else
      rm -f "$sock"
    fi
    ;;
esac
for d in $STATE_DIRS; do
  [ -d "$d" ] || die "$d is missing"
  if ! as_user test -w "$d"; then
    chown "$RUN_UID:$RUN_GID" "$d" 2>/dev/null || true
  fi
  as_user test -w "$d" || die "$d is not writable by uid $RUN_UID"
done

echo "exit-entry: inner=$inner_if ($INNER_ADDR) ip_forward=0 ipv6=off FORWARD=DROP" \
  "inner-in=tcp:$TRANSPARENT_PORT,$CONNECT_PORT,$SOCKS_PORT,$DNS_PORT udp:$DNS_PORT,$UDP_SINK_PORT" \
  "tcp->:$TRANSPARENT_PORT dns->:$DNS_PORT udp->:$UDP_SINK_PORT uid=$RUN_UID"

# Drop to the unprivileged user: no capabilities, none inheritable, an empty
# bounding set, and no way to gain any (no_new_privs).
exec setpriv \
  --reuid="$RUN_UID" --regid="$RUN_GID" --clear-groups \
  --inh-caps=-all --ambient-caps=-all --bounding-set=-all \
  --no-new-privs \
  -- "$@"
