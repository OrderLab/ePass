#!/usr/bin/env bash
# build-pvcheck.sh : build the evaluation's own driver harness/pvcheck.cpp against the libprevail.a and libbtf built by fetch-build.sh.
# Output: $EVAL_PVCHECK (default $EVAL_TOOLS/bin/pvcheck). The --deferred-check mode is not built (it needs a header that is not in this tree).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../env.sh"
PREVAIL_WORK="${PREVAIL_WORK:-$EVAL_WORK/prevail}"
EVAL_PVCHECK="${EVAL_PVCHECK:-$EVAL_TOOLS/bin/pvcheck}"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
S="$EVAL_THIRD_PARTY/prevail"
B="$PREVAIL_WORK/build"
DEPS="$PREVAIL_WORK/deps"
mkdir -p "$(dirname "$EVAL_PVCHECK")"
g++ -std=gnu++23 -O2 -DNDEBUG -flto=auto -fno-fat-lto-objects -DSIZEOF_LONG=8 -DSIZEOF_VOID_P=8 \
  -I"$S/src" -I"$here/harness" -I"$S/external/libbtf/libbtf" -isystem "$S/external" -isystem "$S/external/bpf_conformance/external/elfio" \
  -isystem "$S/external/bpf_conformance/lib/include" -isystem "$S/external/libbtf" -isystem "$DEPS/boost-include" \
  -isystem "$B/_deps/gsl-src/include" \
  "$here/harness/pvcheck.cpp" -o "$EVAL_PVCHECK" "$B/libprevail.a" -ldl "$B/libbtf/libbtf/liblibbtf.a"
echo "built $EVAL_PVCHECK"
