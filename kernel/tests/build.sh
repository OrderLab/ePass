#!/usr/bin/env bash
# Build the in-VM test tools, all static (the VM has its own libc):
#   epass_selftest, p1.blob   kernel ePass selftest (links libepass.a)
#   bpftool                   ePass-bpftool on ePass-libbpf (acceptance.sh)
#   epass_logs                per-program in-kernel ePass outcome (libbpf)
# Needs the uapi headers of an ePass kernel, the branch refactor/kernel of
# ePass-kernel (Linux 7.2.8, in-kernel integration). Pass that checkout; the
# default, the submodule third-party/ePass-kernel, is only right while it is
# on that branch (the default kernel is unmodified Linux 6.12, see
# kernel/userspace):
#   kernel/tests/build.sh <out dir> [kernel tree]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
out="$(mkdir -p "${1:?out dir}" && cd "$1" && pwd)"
tree="$(cd "${2:-$root/third-party/ePass-kernel}" && pwd)"
[ -f "$tree/kernel/bpf/epass/epass_core.rs" ] ||
  { echo "build.sh: $tree has no in-kernel ePass (kernel/bpf/epass); pass a refactor/kernel checkout of ePass-kernel" >&2; exit 1; }

make -s -C "$tree" O="$out/hdr-build" headers_install INSTALL_HDR_PATH="$out/hdr" >/dev/null
cargo build -q --release --manifest-path "$root/core-rs/Cargo.toml" -p epass-capi -p epasstool
cc -O2 -Wall -Werror -static -I "$out/hdr/include" -I "$root/core-rs/epass-core/include" \
  "$here/epass_selftest.c" "$root/core-rs/target/release/libepass.a" -lpthread -ldl -lm \
  -o "$out/epass_selftest"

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
# ePass-bpftool (it builds ePass-libbpf, which links libepass.a) and the
# per-program log loader, both on ePass-libbpf.
tp="$root/third-party"
if [ -f "$tp/ePass-bpftool/src/Makefile" ]; then
  mkdir -p "$out/bpftool-build"
  make -s -C "$tp/ePass-bpftool/src" -j"$(nproc)" EXTRA_LDFLAGS=-static feature-libelf-zstd=1 \
    OUTPUT="$out/bpftool-build/" >/dev/null
  cp "$out/bpftool-build/bpftool" "$out/bpftool"
  make -s -C "$tp/ePass-libbpf/src" -j"$(nproc)" BUILD_STATIC_ONLY=1 OBJDIR="$out/libbpf" \
    DESTDIR="$out/libbpf-inst" INCLUDEDIR=/include all install_headers >/dev/null
  cc -O2 -static -I "$out/libbpf-inst/include" -I "$tp/ePass-libbpf/include/uapi" \
    "$here/epass_logs.c" "$out/libbpf/libbpf.a" -lelf -lz -lzstd -lpthread -ldl -lm \
    -o "$out/epass_logs"
fi
echo "built in $out: $(cd "$out" && ls epass_selftest p1.blob bpftool epass_logs 2>/dev/null | tr '\n' ' ')"
