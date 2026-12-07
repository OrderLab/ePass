#!/usr/bin/env bash
# run-bpfix.sh <guest> stock|pipe|loop|all : load the BPFix objects in a guest (as root) and fetch the outputs to
# $EVAL_RAW/bpfix/<series>/{t_stock,t_pipe,t_loop}/ (series 6.12, 6.6, 7.2 by guest name).
# Tools: stock loader $EVAL_VLOAD, pipeline-only loader $EPASS_VLOAD, repair driver $EPASS_LOAD (names set in env.sh).
# Objects: $EVAL_OBJS/bpfix/<case>.o (stage-objects.sh). BPF programs are loaded only inside the guest, never on the host.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
g=${1:?usage: run-bpfix.sh <guest> stock|pipe|loop|all}; what=${2:-all}
gssh="$EVAL_ROOT/kernels/gssh"; gscp="$EVAL_ROOT/kernels/gscp"
HERE="$EVAL_ROOT/corpus/bpfix"; GD="$EVAL_GUEST_DIR/bpfix"
case $g in g66*) series=6.6;; g612*) series=6.12;; g728*) series=7.2;; g618*) series=6.18;; *) echo "run-bpfix.sh: unknown guest '$g'" >&2; exit 2;; esac
out="$EVAL_RAW/bpfix/$series"; mkdir -p "$out"
"$gssh" "$g" "mkdir -p ~/$GD/bin ~/$GD/obj"
tar -C "$EVAL_OBJS/bpfix" -cf - . | "$gssh" "$g" "cd ~/$GD/obj && tar xf -"
"$gscp" "$g" "$EVAL_VLOAD" ":~/$GD/bin/vload-stock"
"$gscp" "$g" "$EPASS_VLOAD" ":~/$GD/bin/vload-epass"
"$gscp" "$g" "$EPASS_LOAD" ":~/$GD/bin/epass-load"
"$gscp" "$g" "$HERE/inputs/rejected.lst" ":~/$GD/bin/rejected.lst"
"$gscp" "$g" "$HERE/guest/run.sh" ":~/$GD/run.sh"
"$gssh" "$g" "cd ~/$GD && chmod +x run.sh bin/* && sudo ./run.sh \$PWD $what"
case $what in all) dirs="t_stock t_pipe t_loop";; stock) dirs=t_stock;; pipe) dirs=t_pipe;; loop) dirs=t_loop;; *) echo "unknown run '$what'" >&2; exit 2;; esac
for d in $dirs; do "$gscp" "$g" -r ":~/$GD/$d" "$out/"; done
echo "outputs in $out"
