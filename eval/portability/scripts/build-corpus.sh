#!/usr/bin/env bash
# Compile the corpus once on the host for -mcpu=v4, v3, v2 and v1 (nothing is loaded here).
#   $PORT_OBJS/<cfg>/<suite>/<name>.bpf.o   (default PORT_OBJS=$EVAL_OBJS/portability)
# suites: lbt  bcc libbpf-tools                          (sources fetched by ../fetch.sh)
#         boot libbpf-bootstrap examples                 (same)
#         st   kernel selftests subset                   (file names in ../corpus/selftests.list; sources from the 7.2.8 tree in $EVAL_KSRC)
#         mod  micro-programs for modern features        (../corpus/micro, written for this evaluation)
#         trun port_run.bpf.c, -mcpu=v4 only             (../corpus/trun, used by run-trun.sh)
# usage: build-corpus.sh [suite...]      (default: lbt boot st mod)
# Inputs that differ from the original run (see README.md): libbpf headers are libbpf 1.8 from $EVAL_LIBBPF_STOCK, UAPI headers come
# from the 7.2.8 tools tree, vmlinux.h for st/mod comes from $PORT_VMLINUX_NEW_DIR (default $EVAL_KART/7.2, else $EVAL_KART/6.12).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${PORT_OBJS:-$EVAL_OBJS/portability}
CLANG=$EVAL_CLANG
STRIP=$EVAL_LLVM_BIN/llvm-strip
KT=$EVAL_KSRC/linux-$EVAL_KVER_7_2
ST=$KT/tools/testing/selftests/bpf
UAPI=$KT/tools/include/uapi
LIBBPF_INC=$EVAL_LIBBPF_STOCK/include-pub
LBT=$EVAL_THIRD_PARTY/bcc/libbpf-tools
BOOT=$EVAL_THIRD_PARTY/libbpf-bootstrap/examples/c
MOD=$here/corpus/micro
LIST=$here/corpus/selftests.list
VM_NEW=${PORT_VMLINUX_NEW_DIR:-$EVAL_KART/7.2}
[ -r "$VM_NEW/vmlinux.h" ] || VM_NEW=$EVAL_KART/6.12
[ -r "$VM_NEW/vmlinux.h" ] || { echo "build-corpus.sh: no vmlinux.h under \$PORT_VMLINUX_NEW_DIR, \$EVAL_KART/7.2 or \$EVAL_KART/6.12" >&2; exit 1; }
T=$EVAL_TMP/portability-build; mkdir -p "$T/stubinc/gnu" "$T/vmlinux-lbt" "$OUT"
: > "$T/stubinc/gnu/stubs-32.h"                         # empty stub: selftest sources include <gnu/stubs-32.h>
ln -sf "$LBT/x86/vmlinux_614.h" "$T/vmlinux-lbt/vmlinux.h"   # the vmlinux.h that libbpf-tools bundle
VMLINUX_LBT=$T/vmlinux-lbt
SYSINC="-idirafter $T/stubinc -idirafter /usr/include/x86_64-linux-gnu -idirafter /usr/include"
CFGS="v4 v3 v2 v1"
SUITES=${*:-lbt boot st mod}
LOG=$OUT/build_corpus.log
: > "$LOG.tmp"

compile() { # cfg suite src incflags...
    local cfg=$1 suite=$2 src=$3; shift 3
    local name; name=$(basename "$src" .c); name=${name%.bpf}
    local out=$OUT/$cfg/$suite/$name.bpf.o
    mkdir -p "$(dirname "$out")"
    if $CLANG -g -O2 -target bpf -mcpu=$cfg -D__TARGET_ARCH_x86 "$@" -c "$src" -o "$out" 2> "$out.err"; then
        $STRIP -g "$out"
        echo "OK $cfg $suite $name"
        rm -f "$out.err"
    else
        echo "FAIL $cfg $suite $name: $(grep -m1 'error' "$out.err")"
        rm -f "$out"
    fi
}
export -f compile
export OUT CLANG STRIP

jobs=()
for cfg in $CFGS; do
  for suite in $SUITES; do
    case $suite in
      lbt)  for f in "$LBT"/*.bpf.c; do
              jobs+=("$cfg lbt $f -I$VMLINUX_LBT -I$LBT -I$LIBBPF_INC -I$UAPI $SYSINC"); done ;;
      boot) for f in "$BOOT"/*.bpf.c; do
              jobs+=("$cfg boot $f -I$VMLINUX_LBT -I$BOOT -I$LIBBPF_INC -I$UAPI $SYSINC"); done ;;
      st)   while read -r f; do
              jobs+=("$cfg st $ST/progs/$f -I$VM_NEW -I$ST/progs -I$ST -I$ST/libarena/include -I$KT/tools/lib -I$KT/tools/include/uapi -I$KT/tools/include -I$LIBBPF_INC -DENABLE_ATOMICS_TESTS -Wno-compare-distinct-pointer-types -Wno-missing-declarations $SYSINC"); done < "$LIST" ;;
      mod)  for f in "$MOD"/*.bpf.c; do
              jobs+=("$cfg mod $f -I$VM_NEW -I$MOD -I$ST -I$ST/libarena/include -I$KT/tools/lib -I$KT/tools/include/uapi -I$LIBBPF_INC $SYSINC"); done ;;
    esac
  done
done
if [ ${#jobs[@]} -gt 0 ]; then
  printf '%s\n' "${jobs[@]}" | xargs -P4 -L1 bash -c 'compile $0 "$@"' >> "$LOG.tmp"
fi
sort "$LOG.tmp" > "$LOG.$(echo $SUITES | tr ' ' _)"; rm -f "$LOG.tmp"

case " $SUITES " in *" trun "*)
  # Reconstructed command: the original invocation of this one object was not recorded.
  mkdir -p "$OUT/trun"
  $CLANG -g -O2 -target bpf -mcpu=v4 -D__TARGET_ARCH_x86 -I"$LIBBPF_INC" -I"$UAPI" -c "$here/corpus/trun/port_run.bpf.c" -o "$OUT/trun/port_run.v4.o" \
    && echo "OK v4 trun port_run" ;; esac
grep -c ^OK "$LOG.$(echo $SUITES | tr ' ' _)"; grep ^FAIL "$LOG.$(echo $SUITES | tr ' ' _)" | head -40
