#!/usr/bin/env bash
# build.sh prepare | build | variants NAME... | all | uapi-epass TREE
#   prepare        copy the vanilla 6.12 source to $HINTS_WORK/linux, apply kernel/hints.patch, and install the patched
#                  uapi header ($HINTS_WORK/uapi-hints/linux/bpf.h) that the loader (harness/hload.c) is compiled against
#   uapi-epass TREE  install the uapi header of a checkout of the ePass kernel branch linux-6.12-epass, where the hint
#                  channel now lives (CONFIG_BPF_HINTS; fields at offset 192), as $HINTS_WORK/uapi-epass/linux/bpf.h
#                  for `make -C eval/hints hload-epass`; that branch is built and booted with scripts/dev/epass-dev
#   build          out-of-tree build of the patched tree (same .config as the vanilla 6.12 kernel of kernels/, clang, LLVM=1);
#                  the image is saved as $HINTS_WORK/kernels/bzImage-v2  ("v2" = hints.patch as shipped)
#   variants NAME  for each variant in kernel/variants/ (v1 holes-v1 m1-backtrack m2-s1-prec m3-liveness m4-narrow):
#                  apply it on top of the patched tree, build, save $HINTS_WORK/kernels/bzImage-NAME, revert the variant
#   all            prepare, build, then every variant
# The vanilla image used as the stock side of comparisons is the 6.12 kernel built by kernels/ (same config);
# it is copied to $HINTS_WORK/kernels/bzImage-vanilla by `prepare`.
# JOBS (default 4) is the make parallelism. A build takes a few minutes; the first one also compiles everything.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"

HINTS_DIR="$EVAL_ROOT/hints"
HINTS_WORK="${HINTS_WORK:-$EVAL_WORK/hints}"
SRC="$EVAL_KSRC/linux-$EVAL_KVER_6_12"
TREE="$HINTS_WORK/linux"
OUT="$HINTS_WORK/build"
KIMG="$HINTS_WORK/kernels"
PATCH="$HINTS_DIR/kernel/hints.patch"
export PATH="$EVAL_LLVM_BIN:$PATH"

die() { echo "build.sh: $*" >&2; exit 1; }

do_prepare() {
    [ -d "$SRC" ] || die "missing $SRC (run kernels/ fetch and unpack first)"
    mkdir -p "$HINTS_WORK" "$KIMG"
    if [ ! -d "$TREE" ]; then
        echo "copying $SRC -> $TREE (about 1.7 GB)"
        cp -a "$SRC" "$TREE"
    fi
    if patch -p1 -R --dry-run -s -d "$TREE" < "$PATCH" >/dev/null 2>&1; then
        echo "hints.patch is already applied in $TREE"
    else
        patch -p1 -d "$TREE" < "$PATCH"
    fi
    mkdir -p "$HINTS_WORK/uapi-hints/linux"
    cp "$TREE/include/uapi/linux/bpf.h" "$HINTS_WORK/uapi-hints/linux/bpf.h"
    local van="$EVAL_KBUILD/6.12/arch/x86/boot/bzImage"
    [ -s "$van" ] && cp "$van" "$KIMG/bzImage-vanilla" || echo "note: $van not found; build the vanilla kernel with kernels/ for the stock side"
}

do_build() {   # do_build NAME
    local name=$1
    [ -d "$TREE" ] || die "run '$0 prepare' first"
    mkdir -p "$OUT" "$KIMG"
    if [ ! -f "$OUT/.config" ]; then
        cp "$EVAL_KART/6.12/config" "$OUT/.config"
        make -C "$TREE" O="$OUT" LLVM=1 olddefconfig
    fi
    make -C "$TREE" O="$OUT" LLVM=1 -j"${JOBS:-4}" bzImage
    cp "$OUT/arch/x86/boot/bzImage" "$KIMG/bzImage-$name"
    echo "built $KIMG/bzImage-$name"
}

do_variant() {  # do_variant NAME
    local n=$1 p="$HINTS_DIR/kernel/variants/$1.patch"
    [ -f "$p" ] || die "no variant $n (see kernel/variants/)"
    patch -p1 -d "$TREE" < "$p"
    if do_build "$n"; then :; else echo "BUILD FAILED $n" >&2; fi
    patch -p1 -R -d "$TREE" < "$p"
}

case "${1:-}" in
    prepare)  do_prepare ;;
    build)    do_build v2 ;;
    variants) shift; [ $# -gt 0 ] || die "usage: $0 variants NAME..."; for n in "$@"; do do_variant "$n"; done ;;
    uapi-epass) [ -f "${2:-}/include/uapi/linux/bpf.h" ] && grep -q hint_info "$2/include/uapi/linux/bpf.h" ||
                  die "usage: $0 uapi-epass <linux-6.12-epass checkout>"
              mkdir -p "$HINTS_WORK/uapi-epass/linux"
              cp "$2/include/uapi/linux/bpf.h" "$HINTS_WORK/uapi-epass/linux/bpf.h" ;;
    all)      do_prepare; do_build v2
              for n in v1 holes-v1 m1-backtrack m2-s1-prec m3-liveness m4-narrow; do do_variant "$n"; done ;;
    *)        sed -n '2,15p' "$0"; exit 2 ;;
esac
