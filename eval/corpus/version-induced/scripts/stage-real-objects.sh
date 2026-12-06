#!/usr/bin/env bash
# stage-real-objects.sh : collect the real-tool objects (everything except the kernel selftests, which are named st__*) of the
# 16 compiler configurations into $EVAL_RAW/version-induced/stage/<cfg>/ and write real_objects.sha256 (hash  cfg/obj).
# Input: $EVAL_OBJS/kernel-7.2/<cfg>/*.bpf.o, the compiler matrix built against the 7.2.8 selftest sources (MATRIX_RUN=7.2 in corpus/matrix).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
src="$EVAL_OBJS/kernel-7.2"
dst="$EVAL_RAW/version-induced/stage"
mkdir -p "$dst"
: > "$EVAL_RAW/version-induced/real_objects.sha256"
n=0
for cfg in ref c17-O2 c18-O2 c19-O2 c20-O2 c21-O0 c21-O1 c21-O3 c21-Os c21-Oz c21-v1 c21-v2 c21-v3 gcc-O1 gcc-O2 gcc-Os; do
  [ -d "$src/$cfg" ] || { echo "stage-real-objects.sh: missing $src/$cfg" >&2; exit 1; }
  mkdir -p "$dst/$cfg"
  for f in "$src/$cfg"/*.bpf.o; do
    b=$(basename "$f")
    case $b in st__*) continue ;; esac
    cp -f "$f" "$dst/$cfg/$b"
    printf '%s  %s/%s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$cfg" "$b" >> "$EVAL_RAW/version-induced/real_objects.sha256"
    n=$((n + 1))
  done
done
echo "$n real-tool objects staged in $dst"
