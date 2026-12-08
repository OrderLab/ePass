#!/usr/bin/env bash
# Static stack bound of the core as a kernel build links it.
#
#   kernel/stack-bound.sh <kernel build dir>
#
# core-rs/scripts/check.sh checks the bound on the core built as the kernel
# builds it, without a kernel tree. This script checks the object of a real
# kernel build: it re-runs the build's own rustc command for
# kernel/bpf/epass/epass_core.o (from its .cmd file) with the LLVM IR emitted
# as well, checks that the object is byte-identical to the build's, and runs
# core-rs/scripts/stack-bound.py on it with the kernel's own rust/core.o.
# Run it with the toolchain of the kernel build (rust-toolchain.toml). The
# kernel's `core` is built with the kernel's flags, so its formatting frames
# differ from the toolchain's libcore that check.sh uses; hence a budget of
# its own (MAX_DEPTH, MAX_FRAME).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
build="$(cd "${1:?kernel build dir}" && pwd)"
cmdf="$build/kernel/bpf/epass/.epass_core.o.cmd"
[ -f "$cmdf" ] || { echo "stack-bound.sh: no $cmdf (not an ePass kernel build)" >&2; exit 1; }
t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT
cmd="$(sed -n 's/^savedcmd_kernel\/bpf\/epass\/epass_core.o := //p' "$cmdf")"
cmd="${cmd%%; *}"
cmd="$(sed -e 's| --emit=dep-info=[^ ]*||' \
  -e "s| --emit=obj=[^ ]*| --emit=obj=$t/epass_core.o --emit=llvm-ir=$t/epass_core.ll|" \
  -e "s| --out-dir [^ ]*| --out-dir $t|" <<<"$cmd")"
(cd "$build" && export RUSTC_BOOTSTRAP=1 && eval "$cmd")
cmp -s "$t/epass_core.o" "$build/kernel/bpf/epass/epass_core.o" ||
  { echo "stack-bound.sh: the rebuilt object differs from the build's (another rustc?)" >&2; exit 1; }
python3 "$repo/core-rs/scripts/stack-bound.py" "$t/epass_core.o" "$t/epass_core.ll" \
  --core-obj "$build/rust/core.o" @"$repo/core-rs/scripts/stack-bound.args" \
  --max-depth "${MAX_DEPTH:-7424}" --max-frame "${MAX_FRAME:-1920}" "${@:2}"
