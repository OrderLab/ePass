#!/usr/bin/env bash
# Structural gates for the v2 core. Run from anywhere; exits non-zero on the
# first failing gate. Set MIRI=1 to also run Miri on epass-core.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }

step "tests (release)"
cargo test --release --workspace --quiet

step "clippy: no-panic lints on epass-core, then the workspace"
cargo clippy -p epass-core --all-targets --features text,ffi -- -D warnings
cargo clippy --workspace --all-targets -- -D warnings

step "no_std build (x86_64-unknown-none)"
cargo build -p epass-core --target x86_64-unknown-none --quiet
cargo build -p epass-core --target x86_64-unknown-none --features text --quiet
cargo build -p epass-core --target x86_64-unknown-none --features ffi --quiet

step "kernel constraints: no 128-bit or float intrinsics in epass-core"
# The kernel's compiler_builtins panics on these (rust/compiler_builtins.rs).
cargo build -p epass-core --release --target x86_64-unknown-none --features ffi --quiet
bad=$(nm -u target/x86_64-unknown-none/release/libepass_core.rlib 2>/dev/null \
  | awk '/ U /{print $2}' | grep -E '^__(.*ti[34]|.*[sd]f[23]|.*[sd]i[sd]f|fix.*f.*i|float.*)$' | sort -u || true)
if [ -n "$bad" ]; then
  echo "epass-core references intrinsics the kernel does not provide:"; echo "$bad"; exit 1
fi

step "kernel stack: static bound of epass-core below epass_compile"
# In the kernel the core runs on the loader's 16 KiB stack (kernel/README.md).
# The object is built as kernel/bpf/epass/Makefile builds it (opt-level 2, one
# codegen unit, panic=abort, no overflow checks; static relocation and no
# jump tables as in the kernel's rustc flags), with its LLVM IR for the calls
# through pointers; the frames of the `core` functions it calls come from the
# toolchain's libcore. scripts/stack-bound.py explains the model. Budget: the
# deepest path may use at most MAX_DEPTH bytes below epass_compile's entry, no
# frame more than MAX_FRAME; recursion only where scripts/stack-bound.args
# lists it, with the number of activations its depth argument allows.
sb="$(mktemp -d)"
cargo rustc -q -p epass-core --profile kernel --target x86_64-unknown-none --features ffi -- \
  -Crelocation-model=static -Cjump-tables=n -Csymbol-mangling-version=v0 \
  --emit=obj="$sb/epass_core.o",llvm-ir="$sb/epass_core.ll"
# The sysroot of this directory's toolchain (rust-toolchain.toml), not of
# whatever toolchain is the default in the temporary directory.
sysroot="$(rustc --print sysroot)"
(cd "$sb" && ar x "$sysroot"/lib/rustlib/x86_64-unknown-none/lib/libcore-*.rlib)
python3 scripts/stack-bound.py "$sb/epass_core.o" "$sb/epass_core.ll" --core-obj "$sb"/core-*.o \
  @scripts/stack-bound.args --max-depth "${MAX_DEPTH:-6912}" --max-frame "${MAX_FRAME:-1920}" --path-only
rm -rf "$sb"

step "C ABI: epass.h + libepass.a smoke test"
smoke="$(mktemp -d)/smoke"
cc -std=c11 -Wall -Wextra -Werror -I epass-core/include epass-capi/tests/c/smoke.c \
  target/release/libepass.a -lpthread -ldl -lm -o "$smoke"
"$smoke"

if [ "${MIRI:-0}" = 1 ]; then
  step "miri"
  cargo +nightly miri test -p epass-core
fi

printf '\nall gates passed\n'
