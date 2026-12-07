#!/usr/bin/env bash
# Kernel-level check of the two lowerings (xadd_dead, sdiv_lower): load port_run.v4.o (clang -mcpu=v4) through the ePass hook with
# BPF_PROG_TEST_RUN in the guest of each kernel and keep the outputs in $PORT_RES/trun/<name>.{sd,xa}.{stock,epass_v3,epass_v1}.txt.
# usage: run-trun.sh <image> ...      (distribution images: u2004 d11 u2204 d12 u2404 d13)
# Needs: the loader/runner built by build-gload.sh (PORT_TRUN) and corpus/trun/port_run.v4.o built by build-corpus.sh trun.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PORT_RES=${PORT_RES:-$EVAL_RAW/portability}
OBJS=${PORT_OBJS:-$EVAL_OBJS/portability}
TRUN=${PORT_TRUN:-$EVAL_TOOLS/bin/trun-epass}
T=$here/../corpus/trun; VM=$here/vm.sh; U=bpf@$EVAL_GUEST_HOST
mkdir -p "$PORT_RES/trun"
for name in "$@"; do
  "$VM" up "$name" || exit 1
  "$VM" ssh "$name" 'rm -rf ~/t; mkdir -p ~/t'
  "$VM" scp "$name" "$TRUN" "$OBJS/trun/port_run.v4.o" "$T/sd.cases" "$T/xa.cases" "$U:t/"
  "$VM" ssh "$name" 'uname -r' > "$PORT_RES/trun/$name.uname.txt"
  for prog in sd xa; do
    # without ePass (the kernel's own verdict on the v4 object) and with ePass lowering to the old ISA
    "$VM" ssh "$name" "cd ~/t && sudo ./$(basename "$TRUN") port_run.v4.o $prog 10 < $prog.cases" > "$PORT_RES/trun/$name.$prog.stock.txt" 2>&1
    "$VM" ssh "$name" "cd ~/t && sudo env LIBBPF_ENABLE_EPASS=1 LIBBPF_EPASS_GOPT=isa=v3 ./$(basename "$TRUN") port_run.v4.o $prog 10 < $prog.cases" > "$PORT_RES/trun/$name.$prog.epass_v3.txt" 2>&1
    "$VM" ssh "$name" "cd ~/t && sudo env LIBBPF_ENABLE_EPASS=1 LIBBPF_EPASS_GOPT=isa=v1 ./$(basename "$TRUN") port_run.v4.o $prog 10 < $prog.cases" > "$PORT_RES/trun/$name.$prog.epass_v1.txt" 2>&1
  done
  "$VM" down "$name"
done
