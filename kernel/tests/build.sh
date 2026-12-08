#!/usr/bin/env bash
# Build the in-VM test tools, all static (the VM has its own libc):
#   epass_selftest, p1.blob   kernel ePass selftest (ePass-libbpf, which
#                             includes libepass.a); p1.blob is an IR blob the
#                             selftest uses to check that the kernel refuses IR
#   bpftool                   ePass-bpftool on ePass-libbpf (acceptance.sh)
#   epass_logs                per-program in-kernel ePass outcome (libbpf)
#   epass_accept              acceptance loader: one program at a time, verdict,
#                             verified instructions, hashes of what the kernel kept
# Needs the uapi headers of an ePass kernel, the branch linux-6.12-epass of
# ePass-kernel (Linux 6.12.120 with the in-kernel integration). Pass that
# checkout; the default, the submodule third-party/ePass-kernel, is only
# right while it is on that branch (the default kernel is unmodified Linux
# 6.12.120, see kernel/userspace):
#   kernel/tests/build.sh <out dir> [kernel tree]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
out="$(mkdir -p "${1:?out dir}" && cd "$1" && pwd)"
tree="$(cd "${2:-$root/third-party/ePass-kernel}" && pwd)"
[ -f "$tree/kernel/bpf/epass/epass_core.rs" ] ||
  { echo "build.sh: $tree has no in-kernel ePass (kernel/bpf/epass); pass a linux-6.12-epass checkout of ePass-kernel" >&2; exit 1; }
jobs="${JOBS:-$(nproc)}"
tp="$root/third-party"

make -s -C "$tree" O="$out/hdr-build" headers_install INSTALL_HDR_PATH="$out/hdr" >/dev/null
cargo build -q --release --manifest-path "$root/core-rs/Cargo.toml" -p epass-capi -p epasstool
# ePass-libbpf (its libbpf.a contains libepass.a) for the selftest and the
# loaders; the kernel's uapi headers come first, so the selftest checks the
# kernel's attribute layout and libbpf brings its own.
make -s -C "$tp/ePass-libbpf/src" -j"$jobs" BUILD_STATIC_ONLY=1 OBJDIR="$out/libbpf" \
  DESTDIR="$out/libbpf-inst" INCLUDEDIR=/include all install_headers >/dev/null
cc -O2 -Wall -Werror -static -I "$out/hdr/include" -I "$out/libbpf-inst/include" \
  -I "$root/core-rs/epass-core/include" "$here/epass_selftest.c" "$out/libbpf/libbpf.a" \
  -lelf -lz -lzstd -lpthread -ldl -lm -o "$out/epass_selftest"

# p1 from epass_selftest.c as a dump file, lifted to an IR blob.
python3 - "$out/p1.txt" <<'PY'
import sys
def ins(code, dst=0, src=0, off=0, imm=0):
    return code | dst << 8 | src << 12 | (off & 0xffff) << 16 | (imm & 0xffffffff) << 32
p1 = [ins(0x85, imm=7), ins(0xb7, 2, imm=5), ins(0xb7, 3, imm=7), ins(0x2f, 2, 3),
      ins(0x7b, 10, 2, -8), ins(0x79, 4, 10, -8), ins(0x0f, 0, 4), ins(0x25, 0, off=1, imm=1000),
      ins(0xb7, 0), ins(0x95)]
open(sys.argv[1], "w").write("".join(f"{x}\n" for x in p1))
PY
"$root/core-rs/target/release/epasstool" lift -q "$out/p1.txt" -o "$out/p1.blob"
# ePass-bpftool (on ePass-libbpf) and the per-program log loader.
if [ -f "$tp/ePass-bpftool/src/Makefile" ]; then
  mkdir -p "$out/bpftool-build"
  make -s -C "$tp/ePass-bpftool/src" -j"$jobs" EXTRA_LDFLAGS=-static feature-libelf-zstd=1 \
    OUTPUT="$out/bpftool-build/" >/dev/null
  cp "$out/bpftool-build/bpftool" "$out/bpftool"
fi
for t in epass_logs epass_accept; do
  cc -O2 -Wall -static -I "$out/libbpf-inst/include" -I "$tp/ePass-libbpf/include/uapi" \
    "$here/$t.c" "$out/libbpf/libbpf.a" -lelf -lz -lzstd -lpthread -ldl -lm -o "$out/$t"
done
echo "built in $out: $(cd "$out" && ls epass_selftest p1.blob bpftool epass_logs epass_accept 2>/dev/null | tr '\n' ' ')"
