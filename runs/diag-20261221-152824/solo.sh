#!/bin/sh
# Native tunnels strictly one at a time, alternating the reorder-buffer
# variants: "gaplog" (patched nym-sdk that only logs gaps: the behaviour of
# nym-sdk 4.0.0) and "gapskip" (skips a gap after AIRLOCK_GAP_SKIP_MS).
#   NATIVE_BIN=<patched diag> solo.sh <count> <skip ms>
set -u
here=$(cd "$(dirname "$0")" && pwd)
n=$1
skip=$2
i=0
while [ "$i" -lt "$n" ]; do
  i=$((i + 1))
  OUT_NAME=solo-gaplog "$here/run.sh" n compose 1 --label "gaplog-$i"
  mv "$here/solo-gaplog/native-n-1.jsonl" "$here/solo-gaplog/native-$i.jsonl"
  mv "$here/solo-gaplog/native-n-1.log" "$here/solo-gaplog/native-$i.log"
  AIRLOCK_GAP_SKIP_MS=$skip OUT_NAME=solo-gapskip "$here/run.sh" n compose 1 --label "gapskip-$i"
  mv "$here/solo-gapskip/native-n-1.jsonl" "$here/solo-gapskip/native-$i.jsonl"
  mv "$here/solo-gapskip/native-n-1.log" "$here/solo-gapskip/native-$i.log"
done
