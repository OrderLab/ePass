#!/usr/bin/env bash
# Build the per-program loader gload (tools/gload.c) and the test-run helper (corpus/trun/trun.c), host side, nothing is loaded:
#   gload-stock   gload against stock libbpf ($EVAL_LIBBPF_STOCK: libbpf.a and include-pub/)
#   gload-epass   gload against the repository's libbpf with the ePass hook ($EPASS_LIBBPF_SRC) and the ePass static library ($EPASS_LIB)
#   trun-epass    trun against the same libbpf and library
# Outputs go to $EVAL_TOOLS/bin. The ePass library and its header must already be built from this repository
# (cargo build --release in core-rs/; the path of the library is EPASS_LIB, of the header EPASS_INCLUDE/epass.h).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
EPASS_INCLUDE=${EPASS_INCLUDE:-$EPASS_REPO/core-rs/epass-core/include}
BIN=$EVAL_TOOLS/bin; mkdir -p "$BIN"
W=$EVAL_WORK/portability/libbpf-epass; mkdir -p "$W/obj" "$W/include-pub/bpf"
E=$EPASS_LIBBPF_SRC
[ -s "$EPASS_LIB" ] || { echo "build-gload.sh: $EPASS_LIB not found: build core-rs first (cargo build --release)" >&2; exit 1; }
[ -s "$EVAL_LIBBPF_STOCK/libbpf.a" ] || { echo "build-gload.sh: $EVAL_LIBBPF_STOCK/libbpf.a not found: run corpus/matrix/build-tools.sh" >&2; exit 1; }

# 1. libbpf of the repository (with the ePass hook), built the way libbpf.a of the stock tools is built
CFLAGS_LIB="-g -O2 -std=gnu89 -D_LARGEFILE64_SOURCE -D_FILE_OFFSET_BITS=64 -DLIBBPF -Wno-format-overflow -Wno-unused-parameter"
for c in "$E"/src/*.c; do
  $EVAL_HOST_CC $CFLAGS_LIB -I"$E/src" -I"$E/include" -I"$E/include/uapi" -I"$EPASS_INCLUDE" -c "$c" -o "$W/obj/$(basename "${c%.c}").o" &
done
wait
rm -f "$W/libbpf.a"; ar rcs "$W/libbpf.a" "$W"/obj/*.o
cp "$E"/src/*.h "$W/include-pub/bpf/"; cp "$EPASS_INCLUDE/epass.h" "$W/include-pub/"

# 2. the loaders
LIBS_STOCK="-lelf -lzstd -lz"
LIBS_EPASS="-lelf -lzstd -lz -lpthread -ldl -lm"
$EVAL_HOST_CC -O2 -g -static -Wall -I"$EVAL_LIBBPF_STOCK/include-pub" -I"$E/include/uapi" "$here/tools/gload.c" \
    "$EVAL_LIBBPF_STOCK/libbpf.a" $LIBS_STOCK -o "$BIN/gload-stock"
$EVAL_HOST_CC -O2 -g -static -Wall -I"$W/include-pub" -I"$E/include/uapi" -I"$E/include" "$here/tools/gload.c" \
    "$W/libbpf.a" "$EPASS_LIB" $LIBS_EPASS -o "$BIN/gload-epass"
$EVAL_HOST_CC -O2 -g -static -Wall -I"$W/include-pub" -I"$E/include/uapi" -I"$E/include" "$here/corpus/trun/trun.c" \
    "$W/libbpf.a" "$EPASS_LIB" $LIBS_EPASS -o "$BIN/trun-epass"
ls -la "$BIN"/gload-stock "$BIN"/gload-epass "$BIN"/trun-epass
