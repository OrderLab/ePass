#!/usr/bin/env bash
# usage: build-extra-kernel.sh <full-version> [<experiment patch> ...]
# Build the bzImage of a vanilla kernel that the cost experiments need besides the main kernels (6.6.63, 6.6.66, 6.6.70, 6.14.11,
# 6.15.11, 6.17.13), optionally with experiment patches (../across-kernels/patches/*.patch) applied to a private copy of the source tree.
#   source:  $EVAL_KSRC/linux-<version>   (unpack the tarball fetched by ../fetch.sh into $EVAL_KSRC first)
#   output:  $EVAL_KBUILD/<version>[-<patch tag>]/arch/x86/boot/bzImage, boot it with vm-extra.sh
# The starting configuration is the final .config of the nearest main series in $EVAL_KBUILD (6.6 for 6.6.x, 6.12 otherwise; override
# with BASE_CONFIG=<file>), refreshed with `make olddefconfig`; for 6.18 and later the fragment ../across-kernels/config-6.18.fragment is merged first.
# Warnings of these older trees under clang 21 are not errors (host tools and kernel): HOSTCFLAGS/KCFLAGS below. The sources stay vanilla.
# This is not the recipe the original measurements used (they started from another base configuration): the verifier does not depend on
# the options that differ, but counts on the rebuilt kernels have not been compared with the earlier ones.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../../env.sh"
ver=$1; shift
src="$EVAL_KSRC/linux-$ver"
[ -d "$src" ] || { echo "no source tree $src" >&2; exit 1; }
tag=""
if [ $# -gt 0 ]; then
  for p in "$@"; do b=$(basename "$p" .patch); tag="$tag-${b#*-}"; done
  psrc="$EVAL_KSRC/linux-$ver$tag"
  if [ ! -d "$psrc" ]; then
    cp -a "$src" "$psrc"
    for p in "$@"; do patch -p1 -d "$psrc" < "$p"; done
  fi
  src="$psrc"
fi
out="$EVAL_KBUILD/$ver$tag"
case "$ver" in 6.6.*) series=6.6 ;; *) series=6.12 ;; esac
base="${BASE_CONFIG:-$EVAL_KBUILD/$series/.config}"
[ -f "$base" ] || { echo "no base config $base (build the main kernels with kernels/ first)" >&2; exit 1; }
export PATH="$EVAL_LLVM_BIN:$PATH"
mkdir -p "$out"; cp "$base" "$out/.config"
case "$ver" in
  6.18.*|7.*) ( cd "$out" && KCONFIG_CONFIG="$out/.config" bash "$src/scripts/kconfig/merge_config.sh" -m -Q "$out/.config" "$here/../across-kernels/config-6.18.fragment" ) ;;
esac
M=(make -C "$src" O="$out" LLVM=1 HOSTCFLAGS=-Wno-error=incompatible-pointer-types-discards-qualifiers KCFLAGS=-Wno-error)
"${M[@]}" olddefconfig
date +%s > "$out/.build-start"
"${M[@]}" -j"${JOBS:-6}" bzImage
echo "BUILD-DONE $ver$tag in $(( $(date +%s) - $(cat "$out/.build-start") )) s: $out/arch/x86/boot/bzImage"
