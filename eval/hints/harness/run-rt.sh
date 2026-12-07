#!/usr/bin/env bash
# Run-time cost (BPF_PROG_TEST_RUN) in a stock 6.12 guest: 5 rounds N=50000 (300 repeats), then N=100000 (20 repeats),
# N=1e6 (20 repeats). Timings come from a shared virtual machine: orders of magnitude and ratios only.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
HINTS_WORK="${HINTS_WORK:-$EVAL_WORK/hints}"
HINTS_RESULTS="${HINTS_RESULTS:-$HINTS_WORK/results}"
G="$(dirname "${BASH_SOURCE[0]}")/guest.sh"
mkdir -p "$HINTS_RESULTS"
out=$HINTS_RESULTS/stock-rt.txt; : > "$out"
for r in 1 2 3 4 5; do
  echo "# round $r $("$G" run 'uptime')" >> "$out"
  "$G" run "sudo nice -n 10 ./hload -l 4 -t 300 rt.o rt_plain_50000 rt_mg_50000 rt_iter_50000 rt_a2_50000 rt_c1_50000 rt_b2_50000 rt_d1_50000" >> "$out" 2>&1
done
echo "# N=100000 (20 repeats)" >> "$out"
"$G" run "sudo nice -n 10 ./hload -l 4 -t 20 rt.o rt_plain_100000 rt_mg_100000 rt_iter_100000 rt_a2_100000 rt_c1_100000 rt_b2_100000" >> "$out" 2>&1
echo "# N=1000000 / 150000 plain (20 repeats)" >> "$out"
"$G" run "sudo nice -n 10 ./hload -l 4 -t 20 rt.o rt_plain_150000 rt_mg_1000000 rt_iter_1000000 rt_a2_1000000 rt_c1_1000000 rt_b2_1000000 rt_d1_1000000" >> "$out" 2>&1
echo done
