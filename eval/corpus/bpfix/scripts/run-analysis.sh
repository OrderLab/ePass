#!/usr/bin/env bash
# run-analysis.sh <series> : turn the raw guest outputs of one kernel series ($EVAL_RAW/bpfix/<series>/t_*) into per-case tables.
# Order: run-bpfix.sh <guest> all, then this for each series (6.12, 7.2, ...), then mk_table.py and mk_guard_vs_human.py.
#   results/cases.csv        case index from the dataset (mk_cases.py; needs PyYAML)
#   results/sections.tsv     executable sections and sizes of every object (elf_secs.py)
#   results/stock_verdicts.csv, pipe_verdicts.csv        verdicts of the stock loader and of the pipeline alone (+ _summary.md)
#   results/repair_raw.csv, loop_outcomes.csv, loop_by_label.md, loop_reasons.md     the repair loop
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
series=${1:?usage: run-analysis.sh <series>}
S="$EVAL_ROOT/corpus/bpfix/scripts"
cd "$EVAL_RAW/bpfix/$series"
mkdir -p results
[ -f results/cases.csv ] || "$EVAL_PYTHON" -I "$S/mk_cases.py" results/cases.csv
[ -f results/sections.tsv ] || "$EVAL_PYTHON" -I "$S/elf_secs.py" results/sections.tsv "$EVAL_OBJS"/bpfix/*.o
[ ! -d t_stock ] || "$EVAL_PYTHON" -I "$S/an_verdicts.py" . t_stock results/stock_verdicts
[ ! -d t_pipe ]  || "$EVAL_PYTHON" -I "$S/an_verdicts.py" . t_pipe results/pipe_verdicts
if [ -d t_loop ]; then
  "$EVAL_PYTHON" -I "$S/an_repair.py" t_loop results/repair_raw.csv
  "$EVAL_PYTHON" -I "$S/mk_outcomes.py" results/repair_raw.csv results/loop
fi
