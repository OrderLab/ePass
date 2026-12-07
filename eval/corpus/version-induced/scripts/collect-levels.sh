#!/usr/bin/env bash
# collect-levels.sh <guest> <6.12|6.6> old|oracle : verifier level-2 logs of every candidate (results/list_<ver>.txt) in a guest.
#   old     run in the old-kernel guest of that series            -> $EVAL_RAW/version-induced/old/old_<ver>.jsonl
#   oracle  run in the newer-kernel guest (vanilla 7.2.8, g728)   -> $EVAL_RAW/version-induced/oracle/or_<ver>.jsonl
# The loader is $EVAL_VLOAD (stock libbpf, log level 2, last 60 lines of the log kept); guest/collect.py drives it.
# Run mk_lists.py first (it writes the lists and copies the candidates' objects to stage_c/). BPF is loaded only in the guest.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
g=${1:?usage: collect-levels.sh <guest> <6.12|6.6> old|oracle}; ver=${2:?}; which=${3:?}
gssh="$EVAL_ROOT/kernels/gssh"; gscp="$EVAL_ROOT/kernels/gscp"
HERE="$EVAL_ROOT/corpus/version-induced"; RAW="$EVAL_RAW/version-induced"; GD="$EVAL_GUEST_DIR/version-induced"
case $which in old) out=$RAW/old/old_$ver.jsonl;; oracle) out=$RAW/oracle/or_$ver.jsonl;; *) echo "unknown run '$which'" >&2; exit 2;; esac
mkdir -p "$(dirname "$out")"
"$gssh" "$g" "mkdir -p ~/$GD"
# only the objects named in the list
mkdir -p "$EVAL_TMP"
cut -f1 "$HERE/results/list_$ver.txt" | sort -u > "$EVAL_TMP/vi-$ver.objs"
tar -C "$RAW" -cf - -T "$EVAL_TMP/vi-$ver.objs" | "$gssh" "$g" "cd ~/$GD && tar xf -"
"$gscp" "$g" "$HERE/guest/collect.py" "$HERE/results/list_$ver.txt" ":~/$GD/"
"$gscp" "$g" "$EVAL_VLOAD" ":~/$GD/vload"          # collect.py runs ./vload
"$gssh" "$g" "cd ~/$GD && chmod +x vload && sudo python3 collect.py list_$ver.txt out_$ver.jsonl 2"
"$gscp" "$g" ":~/$GD/out_$ver.jsonl" "$out"
echo "wrote $out"
