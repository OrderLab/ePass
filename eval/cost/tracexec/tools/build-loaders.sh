#!/usr/bin/env bash
# Build the small programs of the tracexec study into $EVAL_TOOLS/bin:
#   ytload-stock   ytload.c against the stock libbpf ($EVAL_LIBBPF_STOCK: libbpf.a, include-pub/, tools/include/)
#   ytload-epass   ytload.c against the repository's libbpf with the ePass hook ($EPASS_LIBBPF_A, headers in $EPASS_LIBBPF_INC) and libepass ($EPASS_LIB)
#   xhelper64      exec helper for the workload (execveat variants), static
#   xhelper32      freestanding i386 helper (exec through int 0x80), needs `gcc -m32`
# The ePass loaders refer to the repository's tools only through the variables of env.sh (EPASS_LIBBPF_A and EPASS_LIBBPF_INC have no
# default: set them in env.local.sh after building libbpf from $EPASS_LIBBPF_SRC). Static linking, as for all loaders run inside guests.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../../../env.sh"
bin="$EVAL_TOOLS/bin"; mkdir -p "$bin"
LB="$EVAL_LIBBPF_STOCK"
"${EVAL_HOST_CC}" -w -g -O2 -static -I"$LB/include-pub" -I"$LB/tools/include/uapi" -I"$LB/tools/include" \
  -o "$bin/ytload-stock" "$here/ytload.c" "$LB/libbpf.a" -lelf -lzstd -lz -lpthread -ldl -lm
: "${EPASS_LIBBPF_A:?set EPASS_LIBBPF_A to the libbpf.a built from the repository's libbpf submodule (hook on)}"
: "${EPASS_LIBBPF_INC:?set EPASS_LIBBPF_INC to the directory holding that libbpf's include-pub/, include/ and include/uapi/}"
"${EVAL_HOST_CC}" -w -g -O2 -static -I"$EPASS_LIBBPF_INC/include-pub" -I"$EPASS_LIBBPF_INC/include/uapi" -I"$EPASS_LIBBPF_INC/include" \
  -o "$bin/ytload-epass" "$here/ytload.c" "$EPASS_LIBBPF_A" "$EPASS_LIB" -lelf -lzstd -lz -lpthread -ldl -lm
"${EVAL_HOST_CC}" -O2 -static -o "$bin/xhelper64" "$here/xhelper.c"
"${EVAL_HOST_CC}" -m32 -static -nostdlib -nostartfiles -Os -fno-stack-protector -fno-pic -no-pie -Wl,--build-id=none -o "$bin/xhelper32" "$here/x32.c"
ls -la "$bin"/ytload-* "$bin"/xhelper*
