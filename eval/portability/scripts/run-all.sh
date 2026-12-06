#!/usr/bin/env bash
# Run one flow on several kernels, one guest at a time.
# usage: run-all.sh <flow: base|lowerings> <image>:<native-isa> ...
#   e.g. run-all.sh base u2004:3 d11:3 u2204:3 d12:3 u2404:4 d13:4
# Native isa = the highest -mcpu level the kernel's verifier knows: 3 for 5.4 to 6.1, 4 for 6.6 and later.
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
flow=${1:?usage: run-all.sh <base|lowerings> <image>:<native-isa> ...}; shift
for p in "$@"; do
  IFS=: read -r name lv <<< "$p"
  echo "##### $(date +%T) $flow $name isa v$lv"
  "$here/run-kernel.sh" "$flow" "$name" "$lv"
done
echo "##### ALL DONE $(date +%T)"
