#!/bin/sh
# Tunnel diagnosis runs: the same harness (crates/airlock-exit/examples/diag.rs)
# natively on macOS and in a container with the exit's compose settings.
#
#   run.sh <sequence> <variant> <count> [diag args...]
#
# sequence: "nd" (native, docker, native, …) or "dn"; or "n"/"d" for one kind.
# variant (docker runs only): one of the names in docker_args below.
# Output: <dir>/<variant>/<kind>-<seq>-<i>.jsonl (stdout) and .log (stderr).
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
native=${NATIVE_BIN:-"$root/target/release/examples/diag"}
image=airlock-diag:dev
seq=$1
variant=$2
count=$3
shift 3

docker network inspect airlockdiag_outer >/dev/null 2>&1 \
  || docker network create airlockdiag_outer >/dev/null

# The exit's settings from box/compose.yaml (outer side; the firewall and the
# inner network only touch box traffic).
compose="--network airlockdiag_outer --read-only
  --tmpfs /tmp:size=16m,mode=1777 --tmpfs /run:size=1m,mode=0755
  --pids-limit 256 --cap-drop ALL --security-opt no-new-privileges:true
  --user 10001:10001
  --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1
  --sysctl net.ipv4.ip_forward=0 -e HOME=/tmp"

docker_args() {
  case "$1" in
    compose) echo "$compose" ;;
    rw) echo "$compose" | sed 's/--read-only//' ;;
    bigtmp) echo "$compose" | sed 's#/tmp:size=16m#/tmp:size=512m#' ;;
    nopids) echo "$compose" | sed 's/--pids-limit 256//' ;;
    root) echo "$compose" | sed 's/--user 10001:10001/--user 0:0/' ;;
    bridge) echo "$compose" | sed 's/--network airlockdiag_outer/--network bridge/' ;;
    plain) echo "--network bridge" ;;
    host) echo "--network host -e HOME=/tmp --read-only --tmpfs /tmp:size=16m --user 10001:10001" ;;
    *) echo "unknown variant $1" >&2; exit 2 ;;
  esac
}

out="$here/${OUT_NAME:-$variant}"
mkdir -p "$out"
i=0
while [ "$i" -lt "$count" ]; do
  i=$((i + 1))
  kinds=$(echo "$seq" | sed 's/./& /g')
  for k in $kinds; do
    case "$k" in
      n)
        f="$out/native-$seq-$i"
        RUST_LOG=${RUST_LOG:-info} "$native" --label "native-$i" "$@" >"$f.jsonl" 2>"$f.log"
        ;;
      d)
        f="$out/docker-$seq-$i"
        name="airlock-diag-$seq-$i-$$"
        # shellcheck disable=SC2046
        docker run --rm --name "$name" $(docker_args "$variant") \
          -e RUST_LOG="${RUST_LOG:-info}" "$image" --label "docker-$i" "$@" >"$f.jsonl" 2>"$f.log"
        ;;
    esac
  done
done
