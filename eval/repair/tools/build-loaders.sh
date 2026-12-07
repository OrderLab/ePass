#!/usr/bin/env bash
# build-loaders.sh: build the small loaders and test-run helpers of the repair evaluation (host side; nothing is loaded).
#
# Outputs, all statically linked, in $EVAL_TOOLS/bin:
#   vload            load every program of an object with the stock libbpf and print the verifier verdict      ($EVAL_VLOAD)
#   vload-epass      the same, linked with the repository's libbpf (ePass hook) and libepass                    ($EPASS_VLOAD)
#   difftest-stock   test-run one program through the stock loader; used for the reference build
#   difftest-epass   the same through the repository's libbpf with the hook on
#   difftest-io      original-versus-output differential tester (loads each program with and without the hook)
#   rawrun           load raw instruction words as a BPF_PROG_TYPE_SYSCALL program and run it once (guest only; no libbpf)
#   veristat-epass   veristat of Linux $EVAL_KVER_7_2 with veristat-epass.patch, linked with the repository's libbpf  ($EPASS_VERISTAT);
#                    needs the fetched kernel source (kernels/fetch-kernels.sh $EVAL_KVER_7_2), or EPASS_VERISTAT_SRC naming an
#                    already patched file. The stock verdict loader $EVAL_VERISTAT is built by corpus/matrix/build-tools.sh
#
# Needs: gcc, make, libelf, zlib and zstd development files; $EVAL_LIBBPF_STOCK (libbpf 1.8 built by the matrix tool build);
# the repository's libbpf sources ($EPASS_LIBBPF_SRC) and libepass ($EPASS_LIB, built from core-rs).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BIN="$EVAL_TOOLS/bin"; mkdir -p "$BIN"
SYSL="-lelf -lzstd -lz -lpthread -ldl -lm"
CC="${EVAL_HOST_CC:-gcc}"

# --- libbpf of the repository (hook included), static, installed below $EVAL_TOOLS/src/libbpf-epass
EP="$EVAL_TOOLS/src/libbpf-epass"
if [ ! -f "$EP/root/usr/lib/libbpf.a" ]; then
    [ -d "$EPASS_LIBBPF_SRC/src" ] || { echo "build-loaders.sh: $EPASS_LIBBPF_SRC/src not found (initialise the ePass-libbpf submodule)" >&2; exit 2; }
    mkdir -p "$EP"
    make -C "$EPASS_LIBBPF_SRC/src" BUILD_STATIC_ONLY=y OBJDIR="$EP/obj" DESTDIR="$EP/root" prefix=/usr LIBDIR=/usr/lib \
         EXTRA_CFLAGS="-I$EPASS_REPO/core-rs/epass-core/include" install
fi
EPI="-I$EP/root/usr/include -I$EPASS_REPO/core-rs/epass-core/include"
EPL="$EP/root/usr/lib/libbpf.a"

# --- raw runner (needs only the kernel UAPI headers)
$CC -w -g -O2 -static -o "$BIN/rawrun" "$here/rawrun.c"

# --- stock flavour
[ -f "$EVAL_LIBBPF_STOCK/libbpf.a" ] || { echo "build-loaders.sh: $EVAL_LIBBPF_STOCK/libbpf.a missing (run corpus/matrix/build-tools.sh)" >&2; exit 2; }
STI="-I$EVAL_LIBBPF_STOCK/include-pub"
$CC -w -g -O2 -static $STI -o "$EVAL_VLOAD" "$here/vload.c" "$EVAL_LIBBPF_STOCK/libbpf.a" $SYSL
$CC -w -g -O2 -static $STI -o "$BIN/difftest-stock" "$here/difftest_ref.c" "$EVAL_LIBBPF_STOCK/libbpf.a" $SYSL

# --- repository flavour (needs libepass.a)
if [ -f "$EPASS_LIB" ]; then
    $CC -w -g -O2 -static $EPI -o "$EPASS_VLOAD" "$here/vload.c" "$EPL" "$EPASS_LIB" $SYSL
    $CC -w -g -O2 -static $EPI -o "$BIN/difftest-epass" "$here/difftest_ref.c" "$EPL" "$EPASS_LIB" $SYSL
    $CC -w -g -O2 -static $EPI -o "$BIN/difftest-io" "$here/difftest_io.c" "$EPL" "$EPASS_LIB" $SYSL
    vs_up="$EVAL_KSRC/linux-$EVAL_KVER_7_2/tools/testing/selftests/bpf/veristat.c"
    if [ -z "${EPASS_VERISTAT_SRC:-}" ] && [ -f "$vs_up" ]; then
        mkdir -p "$EVAL_TOOLS/src"
        EPASS_VERISTAT_SRC="$EVAL_TOOLS/src/veristat-epass.c"
        patch -s -o "$EPASS_VERISTAT_SRC" "$vs_up" "$here/veristat-epass.patch"
    fi
    if [ -n "${EPASS_VERISTAT_SRC:-}" ]; then
        $CC -w -g -O2 -static $EPI -o "$EPASS_VERISTAT" "$EPASS_VERISTAT_SRC" "$EPL" "$EPASS_LIB" $SYSL
    else
        echo "build-loaders.sh: $vs_up not found, $EPASS_VERISTAT not built (kernels/fetch-kernels.sh $EVAL_KVER_7_2)" >&2
    fi
else
    echo "build-loaders.sh: $EPASS_LIB not found, repository-flavour tools not built (cargo build --release -p epass-capi in core-rs)" >&2
fi
ls -la "$BIN"
