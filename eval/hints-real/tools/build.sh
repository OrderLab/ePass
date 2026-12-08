#!/usr/bin/env bash
# Build what the runs need, into $HINTS_REAL_WORK/bin and $HINTS_REAL_WORK/progs:
#   hpload        tools/hpload.c, static, against the repository's libbpf ($EPASS_LIBBPF_SRC: reads .epass.hints)
#   hpload-stock  the same source against $HINTS_REAL_LIBBPF_STOCK_SRC, a checkout of ePass-libbpf from before the
#                 hint section (the submodule commit before it, e.g. `git -C third-party/ePass-libbpf worktree add
#                 DIR <commit>`): the "stock" load of every table
#   mapping.bpf.o progs/mapping.bpf.c (clang 21)
# The search driver is $EPASS_TUNE (cargo build --release in core-rs).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
w=$HINTS_REAL_WORK; mkdir -p "$w/bin" "$w/progs" "$w/build"
: "${HINTS_REAL_LIBBPF_STOCK_SRC:?set HINTS_REAL_LIBBPF_STOCK_SRC (ePass-libbpf without the hint section)}"
for v in hp stock; do
    src=$EPASS_LIBBPF_SRC; [[ $v == stock ]] && src=$HINTS_REAL_LIBBPF_STOCK_SRC
    out=$w/build/libbpf-$v; mkdir -p "$out"
    make -s -C "$src/src" BUILD_STATIC_ONLY=1 OBJDIR="$out" EPASS_RS_DIR="$EPASS_REPO/core-rs" -j"${JOBS:-6}" >/dev/null
    make -s -C "$src/src" install_headers DESTDIR="$out/inst" PREFIX=/ OBJDIR="$out" EPASS_RS_DIR="$EPASS_REPO/core-rs" >/dev/null
    name=hpload def=""; [[ $v == stock ]] && { name=hpload-stock; def=-DHPLOAD_BASE; }
    "$EVAL_HOST_CC" -O2 -Wall -Werror -static $def -I"$out/inst/include" -I"$src/include/uapi" -o "$w/bin/$name" \
        "$here/tools/hpload.c" "$out/libbpf.a" -lelf -lz -lzstd -lpthread -ldl -lm -Wl,--wrap=syscall 2>/dev/null
    echo "built $w/bin/$name"
done
"$EVAL_CLANG" -O2 -g -target bpf -mcpu=v3 -I"/usr/include/$("$EVAL_HOST_CC" -dumpmachine)" -I"$w/build/libbpf-hp/inst/include" \
    -I"$EPASS_LIBBPF_SRC/include/uapi" -c "$here/progs/mapping.bpf.c" -o "$w/progs/mapping.bpf.o"
echo "built $w/progs/mapping.bpf.o"
