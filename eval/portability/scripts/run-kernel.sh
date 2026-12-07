#!/usr/bin/env bash
# Boot one distribution-kernel guest, run one flow of the matrix, fetch the raw output to $PORT_RES, shut the guest down.
# usage: run-kernel.sh <flow: base|lowerings> <image-name> <native-isa 3|4> [quick]
#   base       stock loader rows for -mcpu v4..v1, ePass rows, ablations (guest-run-base.sh); output $PORT_RES/<image>/
#   lowerings  the rows that isolate the two lowerings (guest-run-lowerings.sh);            output $PORT_RES/lowerings/<image>/
# PORT_RES defaults to $EVAL_RAW/portability. PORT_BASE_POPT (default '!sdiv_lower,!xadd_dead') is the pass list appended in the base
# flow, so that flow reproduces the behaviour before the two lowerings existed.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
flow=$1; name=$2; lv=$3; q=${4:-}
PORT_RES=${PORT_RES:-$EVAL_RAW/portability}
OBJS=${PORT_OBJS:-$EVAL_OBJS/portability}                 # build-corpus.sh output: v4/ v3/ v2/ v1/
GLOAD_STOCK=${PORT_GLOAD_STOCK:-$EVAL_TOOLS/bin/gload-stock}
GLOAD_EPASS=${PORT_GLOAD_EPASS:-$EVAL_TOOLS/bin/gload-epass}
case $flow in
  base)      gs=guest-run-base.sh;      out=$PORT_RES/$name ;;
  lowerings) gs=guest-run-lowerings.sh; out=$PORT_RES/lowerings/$name ;;
  *) echo "run-kernel.sh: flow must be base or lowerings" >&2; exit 2 ;;
esac
VM=$here/vm.sh; U=bpf@$EVAL_GUEST_HOST
mkdir -p "$out" "$EVAL_TMP"
if ! "$VM" ssh "$name" true 2>/dev/null; then "$VM" up "$name" || exit 1; fi
tar czf "$EVAL_TMP/port_corpus.tgz" -C "$OBJS" --transform 's,^,corpus/,' v4 v3 v2 v1 2>/dev/null
"$VM" ssh "$name" 'sudo rm -rf ~/g; mkdir -p ~/g'
cp "$GLOAD_EPASS" "$EVAL_TMP/port_gload-epass"; cp "$GLOAD_STOCK" "$EVAL_TMP/port_gload-stock"      # the guest scripts call ./gload-stock whatever the host file is called
"$VM" scp "$name" "$EVAL_TMP/port_corpus.tgz" "$EVAL_TMP/port_gload-stock" "$EVAL_TMP/port_gload-epass" "$here/$gs" "$U:g/"
"$VM" ssh "$name" "cd ~/g && tar xzf port_corpus.tgz && rm port_corpus.tgz && mv port_gload-epass gload-epass && mv port_gload-stock gload-stock && chmod +x $gs"
benv=; [ "$flow" = base ] && benv="BASE_POPT='${PORT_BASE_POPT-!sdiv_lower,!xadd_dead}'"
"$VM" ssh "$name" "cd ~/g && $benv ./$gs $lv $q" > "$out/guest_run.out" 2>&1
"$VM" ssh "$name" 'cd ~/g && tar czf - out' > "$out/out.tgz"
mkdir -p "$out/raw" && tar xzf "$out/out.tgz" -C "$out/raw"
"$VM" ssh "$name" 'uname -r' > "$out/kernel.txt" 2>&1
ls "$out"/raw/out/*.csv | wc -l
"$VM" down "$name"
