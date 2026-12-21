#!/bin/sh
# Entry for the `box` container. In sealed mode, point the default route and
# the resolver at exit; then drop to an unprivileged user with no capabilities
# and no way to gain any, and run the user command.
#
# AIRLOCK_MODE=sealed  (default) route + resolver via exit
# AIRLOCK_MODE=control same image and privilege drop, network left as Docker set it
#
# AIRLOCK_IDENTITY=<label> (sealed only; `airlock run --identity`): the
# command's proxied traffic names that identity, and exit carries it on that
# identity's own tunnel. exit learns the identity only from a proxy request
# (SOCKS5 username, CONNECT Proxy-Authorization), never from a redirected
# connection, so the box gets proxy settings naming it and NO default route
# (checked below: the box exits non-zero if one is left). Before the box
# starts, `airlock run` puts the box address in identity-required mode at
# exit, so a request without a label and any redirected connection are
# refused (`identity_required`) rather than carried by the default tunnel.
# The label is not access control: a program in the box can name another
# label. Identities separate the flows of a cooperating agent onto
# different tunnels; they do not isolate mutually distrusting programs.
set -eu

MODE=${AIRLOCK_MODE:-sealed}
EXIT_ADDR=${AIRLOCK_EXIT_ADDR:-10.77.0.2}
RUN_UID=${AIRLOCK_UID:-1000}

IDENTITY=${AIRLOCK_IDENTITY:-}
if [ -n "$IDENTITY" ]; then
  [ "$MODE" = sealed ] || { echo "box-entry: AIRLOCK_IDENTITY needs AIRLOCK_MODE=sealed" >&2; exit 1; }
  case "$IDENTITY" in
    default | *[!a-z0-9_-]*)
      echo "box-entry: AIRLOCK_IDENTITY must be 1 to 32 of a-z 0-9 _ - (not default)" >&2
      exit 1
      ;;
  esac
  [ "${#IDENTITY}" -le 32 ] || { echo "box-entry: AIRLOCK_IDENTITY is longer than 32" >&2; exit 1; }
fi

case "$MODE" in
  sealed)
    if [ -n "$IDENTITY" ]; then
      # No default route: the inner link (exit's listeners and DNS) only.
      ip route del default 2>/dev/null || true
      if [ -n "$(ip -4 route show default)" ]; then
        echo "box-entry: a default route is still set; refusing to run with an identity" >&2
        exit 1
      fi
      # The password part is ignored by exit; some clients send credentials
      # only when there is one. Plain-HTTP requests through the HTTP proxy
      # are refused by exit (CONNECT only): they fail, never leak.
      p="http://$IDENTITY:x@$EXIT_ADDR:15002"
      s="socks5h://$IDENTITY:x@$EXIT_ADDR:15003"
      export HTTPS_PROXY="$p" https_proxy="$p" HTTP_PROXY="$p" http_proxy="$p" \
        ALL_PROXY="$s" all_proxy="$s" NODE_USE_ENV_PROXY=1
      unset NO_PROXY no_proxy
    else
      ip route replace default via "$EXIT_ADDR"
    fi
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
