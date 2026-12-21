#!/bin/sh
# One tunnel in a container (compose settings) with Nym debug logs, plus the
# container's own view of its TCP connections every 5 s (`ss -tnio`: send
# queue, unacknowledged segments, retransmissions on the gateway WebSocket).
#
#   debug.sh <name> [extra docker args...]
set -u
here=$(cd "$(dirname "$0")" && pwd)
name=$1
shift
out="$here/debug"
mkdir -p "$out"
docker network inspect airlockdiag_outer >/dev/null 2>&1 \
  || docker network create airlockdiag_outer >/dev/null
log="${DIAG_LOG:-}info,nym_smolmix=debug,nym_sdk::mixnet::stream=debug,nym_client_core::client::replies=debug,nym_gateway_client=debug,nym_client_core::client::real_messages_control=debug,nym_client_core::client::mix_traffic=debug"
c="airlock-diag-debug-$name"
docker run -d --name "$c" --network airlockdiag_outer --read-only \
  --tmpfs /tmp:size=16m,mode=1777 --tmpfs /run:size=1m,mode=0755 \
  --pids-limit 256 --cap-drop ALL --security-opt no-new-privileges:true \
  --user 10001:10001 \
  --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1 \
  --sysctl net.ipv4.ip_forward=0 -e HOME=/tmp -e RUST_LOG="$log" "$@" \
  airlock-diag:dev --label "debug-$name" >/dev/null
start=$(date +%s)
: >"$out/$name.ss"
while [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = true ]; do
  echo "--- t=$(( $(date +%s) - start ))" >>"$out/$name.ss"
  docker exec "$c" ss -tnio state established 2>/dev/null >>"$out/$name.ss"
  sleep 5
done
docker logs "$c" >"$out/$name.jsonl" 2>"$out/$name.log"
docker rm "$c" >/dev/null
