#!/bin/sh
# Entry for the `box` container. In sealed mode, point the default route and
# the resolver at exit; then drop to an unprivileged user with no capabilities
# and no way to gain any, and run the user command.
#
# AIRLOCK_MODE=sealed  (default) route + resolver via exit
# AIRLOCK_MODE=control same image and privilege drop, network left as Docker set it
set -eu

MODE=${AIRLOCK_MODE:-sealed}
EXIT_ADDR=${AIRLOCK_EXIT_ADDR:-10.77.0.2}
RUN_UID=${AIRLOCK_UID:-1000}

case "$MODE" in
  sealed)
    ip route replace default via "$EXIT_ADDR"
    # compose mounts a fixed resolv.conf (the root filesystem is read-only).
    # Without that mount, overwrite Docker's bind-mounted file in place.
    if ! grep -qx "nameserver $EXIT_ADDR" /etc/resolv.conf; then
      printf 'nameserver %s\noptions ndots:0 timeout:8 attempts:2\n' "$EXIT_ADDR" > /etc/resolv.conf
    fi
    ;;
  control)
    ;;
  *)
    echo "box-entry: unknown AIRLOCK_MODE=$MODE" >&2
    exit 1
    ;;
esac

export HOME=/home/agent USER=agent
exec setpriv \
  --reuid="$RUN_UID" --regid="$RUN_UID" --clear-groups \
  --inh-caps=-all --ambient-caps=-all --bounding-set=-all \
  --no-new-privs \
  -- "$@"
