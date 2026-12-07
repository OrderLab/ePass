#!/usr/bin/env bash
# The vanilla 6.6.163 column: run guest-run-vanilla.sh in the 6.6.163 guest of kernels/ and fetch the raw output
# to $PORT_RES/lowerings/<guest>/ (the vanilla column is read from the lowerings directory by the table scripts).
# usage: run-vanilla.sh [guest]    (default g66; the guest is started if it is down and left as found)
set -u
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
g=${1:-g66}
PORT_RES=${PORT_RES:-$EVAL_RAW/portability}
OBJS=${PORT_OBJS:-$EVAL_OBJS/portability}
GLOAD_STOCK=${PORT_GLOAD_STOCK:-$EVAL_TOOLS/bin/gload-stock}
GLOAD_EPASS=${PORT_GLOAD_EPASS:-$EVAL_TOOLS/bin/gload-epass}
K=$EVAL_ROOT/kernels; out=$PORT_RES/lowerings/$g; GD=$EVAL_GUEST_DIR/portability
mkdir -p "$out" "$EVAL_TMP"
was_up=0; "$K/vm.sh" status "$g" 2>&1 | grep -q running && was_up=1
"$K/vm.sh" up "$g" || exit 1
tar czf "$EVAL_TMP/port_corpus.tgz" -C "$OBJS" --transform 's,^,corpus/,' v4 v3 v2 v1
cp "$GLOAD_EPASS" "$EVAL_TMP/port_gload-epass"; cp "$GLOAD_STOCK" "$EVAL_TMP/port_gload-stock"
"$K/gssh" "$g" "sudo rm -rf ~/$GD; mkdir -p ~/$GD/g"
"$K/gscp" "$g" "$EVAL_TMP/port_corpus.tgz" "$EVAL_TMP/port_gload-stock" "$EVAL_TMP/port_gload-epass" "$here/guest-run-vanilla.sh" ":~/$GD/g/"
"$K/gssh" "$g" "cd ~/$GD/g && tar xzf port_corpus.tgz && rm port_corpus.tgz && mv port_gload-epass gload-epass && mv port_gload-stock gload-stock && chmod +x guest-run-vanilla.sh"
"$K/gssh" "$g" "cd ~/$GD/g && EVAL_GUEST_DIR=$EVAL_GUEST_DIR ./guest-run-vanilla.sh" > "$out/guest_run.out" 2>&1
"$K/gssh" "$g" "cd ~/$GD/g && tar czf - out" > "$out/out.tgz"
mkdir -p "$out/raw" && tar xzf "$out/out.tgz" -C "$out/raw"
"$K/gssh" "$g" 'uname -r' > "$out/kernel.txt"
"$K/gssh" "$g" "sudo rm -rf ~/$GD"
if [ $was_up = 0 ]; then "$K/vm.sh" down "$g"; else echo "$g was already up: left running"; fi
