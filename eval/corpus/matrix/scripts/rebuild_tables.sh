#!/usr/bin/env bash
# Regenerate every derived table of one run from its verdict data ($WORK/results/raw + compile CSVs + funcs.csv).
# usage: rebuild_tables.sh        (MATRIX_RUN=6.12 or 6.6)
# The steps that compare with the 7.2.8 run need MATRIX_REF728_RESULTS and are skipped when it is not set.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RUN=${MATRIX_RUN:-6.12}
W=$EVAL_RAW/matrix/$RUN
mkdir -p "$W/logs" "$W/results"
py() { local s=$1; shift; "$EVAL_PYTHON" -I -B "$HERE/$s" "$@"; }
py analyze.py > "$W/logs/analyze.out"
py rootcause.py > "$W/results/rootcause_table.txt"
py wide.py
py write_lists.py
py make_tables.py > "$W/results/table_matrix.md"
py corpus_stats.py > "$W/results/corpus_stats.txt"
if [ "$RUN" = 6.6 ]; then
  py genuine_stats.py --exclude-config c21-O0 > "$W/results/genuine_stats.txt"
elif [ -n "${MATRIX_REF728_RESULTS:-}" ]; then
  py cluster_stats.py > "$W/logs/cluster_stats.out"
  py headline_table.py > "$W/logs/headline_table.out"
  py compare_728.py > "$W/logs/compare_728.out"
  py compare_known_good.py > "$W/results/known_good_compare.md"
else
  py genuine_stats.py > "$W/results/genuine_stats.txt"
  echo "MATRIX_REF728_RESULTS not set: the comparison with 7.2.8 was skipped" >&2
fi
