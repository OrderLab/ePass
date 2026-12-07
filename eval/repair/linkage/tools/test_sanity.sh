#!/usr/bin/env bash
# Sanity check of the linkage patcher on kernel 6.12. Compiles ../sanity/san.bpf.c on the host, makes variants with btf_flip.py,
# loads each in a guest with the stock static veristat (-v -l 2) and prints which functions the verifier validated as global
# ("Validating foo() func#N...") and the instructions processed. Programs are loaded only in the guest.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
K="$EVAL_ROOT/kernels"; GD="$EVAL_GUEST_DIR/linkage"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../sanity" && pwd)"
T="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/btf_flip.py"
W="$EVAL_RAW/repair/linkage/work/sanity"; mkdir -p "$W"; cd "$W"
G=${GUEST:-${EVAL_GUEST_LINKAGE:-g612b}}
CF="-target bpf -O2 -g -mcpu=v3 -D__TARGET_ARCH_x86 -I $EVAL_KART/6.12 -I $EVAL_KART/6.12/bpf -I $EVAL_KHDR/6.12/include"
"$EVAL_CLANG" $CF -c "$SRC/san.bpf.c" -o san.bpf.o
cp san.bpf.o v_orig.o
"$EVAL_PYTHON" -I "$T" san.bpf.o -o v_sfn_g.o --global sfn >/dev/null
"$EVAL_PYTHON" -I "$T" san.bpf.o -o v_gfn_s.o --static gfn >/dev/null
"$EVAL_PYTHON" -I "$T" san.bpf.o -o v_hfn_g.o --global hfn >/dev/null
"$EVAL_PYTHON" -I "$T" san.bpf.o -o v_hfn_g_keephidden.o --global hfn --keep-hidden >/dev/null
"$EVAL_PYTHON" -I "$T" san.bpf.o -o v_all_g.o --global sfn,hfn >/dev/null
"$EVAL_PYTHON" -I "$T" san.bpf.o -o v_all_s.o --static gfn,hfn >/dev/null
"$K/gssh" $G "mkdir -p ~/$GD/sanity; rm -f ~/$GD/sanity/v_*.o"
"$K/gscp" $G v_*.o :~/$GD/sanity/
"$K/gssh" $G "test -x ~/$GD/veristat-stock" || "$K/gscp" $G "$EVAL_VERISTAT" :~/$GD/veristat-stock
for v in orig sfn_g gfn_s hfn_g hfn_g_keephidden all_g all_s; do
  echo "=== v_$v.o"
  "$K/gssh" $G "cd ~/$GD/sanity && sudo nice ../veristat-stock -v -l 2 v_$v.o 2>&1 | grep -E 'Validating|is global|processed|error|failed|FAIL' | head -20"
done
# second check: a program whose cost depends on linkage (static callee with data-dependent branches, 4 call sites)
"$EVAL_CLANG" $CF -c "$SRC/san2.bpf.c" -o san2.bpf.o
"$EVAL_PYTHON" -I "$T" san2.bpf.o -o san2_f_g.o --global f
"$K/gscp" $G san2.bpf.o san2_f_g.o :~/$GD/sanity/
for o in san2.bpf.o san2_f_g.o; do
  echo "=== $o"
  "$K/gssh" $G "cd ~/$GD/sanity && sudo nice ../veristat-stock -v -l 2 $o 2>&1 | grep -E 'Validating|is global|processed'"
done
"$EVAL_PYTHON" -I "$T" --selftest
