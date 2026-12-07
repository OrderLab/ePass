#!/usr/bin/env bash
# Build the user-space test set for a stock kernel, where ePass runs in
# libbpf (LIBBPF_ENABLE_EPASS=1) and the kernel is unmodified:
#   epass_load   static loader on third-party/ePass-libbpf (libepass.a inside):
#                loads each program with ePass off and on and compares
#   objs/*.o     the programs of core-rs/bpftests, built for that kernel
# The objects are built against the kernel's uapi headers and the BTF of its
# vmlinux (vmlinux.h), so the kernel must have been built:
#   kernel/userspace/build.sh <out dir> <kernel tree> <vmlinux>
# JOBS limits the parallel jobs of make and cargo (default: all CPUs).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
out="$(mkdir -p "${1:?out dir}" && cd "$1" && pwd)"
tree="$(cd "${2:?kernel tree}" && pwd)"
vmlinux="$(readlink -f "${3:?vmlinux}")"
tp="$root/third-party"
jobs="${JOBS:-$(nproc)}"
export CARGO_BUILD_JOBS="$jobs"
[[ -f "$tp/ePass-libbpf/src/Makefile" ]] || { echo "build.sh: third-party/ePass-libbpf is missing (git submodule update --init)" >&2; exit 1; }
[[ -f "$vmlinux" ]] || { echo "build.sh: no $vmlinux; build the kernel first" >&2; exit 1; }

# The kernel's uapi headers, for the BPF programs.
make -s -C "$tree" O="$out/hdr-build" headers_install INSTALL_HDR_PATH="$out/hdr" >/dev/null

# libbpf with libepass.a (built by cargo from core-rs) archived into it.
make -s -C "$tp/ePass-libbpf/src" -j"$jobs" BUILD_STATIC_ONLY=1 OBJDIR="$out/libbpf" \
  DESTDIR="$out/libbpf-inst" INCLUDEDIR=/include all install_headers >/dev/null
cc -O2 -Wall -Wextra -Werror -static -I "$out/libbpf-inst/include" -I "$tp/ePass-libbpf/include/uapi" \
  "$here/epass_load.c" "$out/libbpf/libbpf.a" -lelf -lz -lzstd -lpthread -ldl -lm -o "$out/epass_load"

# vmlinux.h from the kernel's BTF, then the programs. tailcall_us.c is a
# user-space program.
"$out/epass_load" --vmlinux-h "$vmlinux" > "$out/vmlinux.h"
rm -rf "$out/objs"
mkdir -p "$out/objs"
built=0
skipped=''
for src in "$root"/core-rs/bpftests/*.c; do
  name="$(basename "$src" .c)"
  [[ "$name" != tailcall_us ]] || continue
  if clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I "$out" -I "$out/libbpf-inst/include" \
      -I "$out/hdr/include" -c "$src" -o "$out/objs/$name.o" 2>"$out/objs/$name.log"; then
    rm "$out/objs/$name.log"
    built=$((built + 1))
  else
    skipped="$skipped $name"
  fi
done
echo "built in $out: epass_load, $built BPF objects${skipped:+; clang failed on:$skipped (see objs/*.log)}"
