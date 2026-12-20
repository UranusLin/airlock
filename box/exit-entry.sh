#!/bin/sh
# Entry for the `exit` container: install the firewall, then run the command
# (default: airlock-exit). Fails closed: any error stops the container.
set -eu

INNER_ADDR=${AIRLOCK_INNER_ADDR:-10.77.0.2}
TRANSPARENT_PORT=${AIRLOCK_TRANSPARENT_PORT:-15001}

# Find the inner interface by its address; interface order is not stable.
inner_if=$(ip -o -4 addr show | awk -v a="$INNER_ADDR" '{split($4, p, "/"); if (p[1] == a) print $2}')
if [ -z "$inner_if" ]; then
  echo "exit-entry: no interface has $INNER_ADDR" >&2
  exit 1
fi

# exit never routes box packets. ip_forward is set to 0 by compose (sysctls);
# /proc/sys is read-only here, so check rather than set.
if [ "$(cat /proc/sys/net/ipv4/ip_forward)" != "0" ]; then
  echo "exit-entry: net.ipv4.ip_forward is not 0" >&2
  exit 1
fi
iptables -P FORWARD DROP

# All TCP arriving from the box goes to the transparent listener, except DNS
# over TCP addressed to exit itself (the resolver, Task 3).
iptables -t nat -N AIRLOCK_INNER
iptables -t nat -A AIRLOCK_INNER -d "$INNER_ADDR" -p tcp --dport 53 -j RETURN
iptables -t nat -A AIRLOCK_INNER -p tcp -j REDIRECT --to-ports "$TRANSPARENT_PORT"
iptables -t nat -A PREROUTING -i "$inner_if" -j AIRLOCK_INNER

echo "exit-entry: inner=$inner_if ($INNER_ADDR) ip_forward=0 FORWARD=DROP tcp->:$TRANSPARENT_PORT"
exec "$@"
