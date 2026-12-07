#!/usr/bin/env bash
# usage: kcfg.sh <6.12|6.6|6.18|7.2|full-version> : create/refresh $EVAL_KBUILD/<series>/.config
#   default:  install the committed configuration config/<series>.config and run `make olddefconfig` (idempotent).
#   EVAL_KCONFIG_BASE=<file>: redo the original derivation instead: merge config/eval.fragment (and, for 6.18, config/6.18-extra.fragment)
#             over <file> (a configuration of the repository development kernel with Rust and ePass options off), then
#             olddefconfig, mod2yesconfig (every =m becomes =y: no module is needed to boot), olddefconfig.
#             The committed configurations are the output of that derivation; this branch has not been re-run since.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
series=$1; full=$(kfull "$series")
src=$EVAL_KSRC/linux-$full; out=$EVAL_KBUILD/$series
[ -d "$src" ] || { echo "kcfg.sh: $src missing (run kernels/fetch-kernels.sh $full)" >&2; exit 1; }
export PATH=$EVAL_LLVM_BIN:$PATH
mkdir -p "$out"
if [ -n "${EVAL_KCONFIG_BASE:-}" ]; then
    cp "$EVAL_KCONFIG_BASE" "$out/.config"
    frags=("$here/config/eval.fragment")
    if [[ $series == 6.18* ]]; then frags+=("$here/config/6.18-extra.fragment"); fi
    ( cd "$out" && KCONFIG_CONFIG="$out/.config" bash "$src/scripts/kconfig/merge_config.sh" -m -Q "$out/.config" "${frags[@]}" )
    make -C "$src" O="$out" LLVM=1 olddefconfig
    make -C "$src" O="$out" LLVM=1 mod2yesconfig
    make -C "$src" O="$out" LLVM=1 olddefconfig
else
    cp "$(kcfgfile "$series")" "$out/.config"
    make -C "$src" O="$out" LLVM=1 olddefconfig
fi
echo "kcfg: $out/.config"
