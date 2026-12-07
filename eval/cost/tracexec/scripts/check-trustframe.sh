#!/usr/bin/env bash
# For tracexec objects that load on 6.12.120: ePass's trusted frame extent per function versus the verifier's complete stack depth of the same object.
# This checks the lifter option the case study was measured with (`trustframe`, an assumption replaced by an analysis in the landed core); it needs a
# build that still has that option (EVAL_EPASS_GOPT=trustframe) and the hook loader ytload-epass. check_trustframe.py then compares the two.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../../../env.sh"
g=${1:-g612d}; X="${EVAL_COST_WORK:-$EVAL_RAW/cost}/tracexec"; gd="$EVAL_GUEST_DIR/cost/tracexec"
gssh="$EVAL_ROOT/kernels/gssh"; gscp="$EVAL_ROOT/kernels/gscp"
for lab in e50de2f_c18_rel e50de2f_c19_rel de25344_c18_rel de25344_c19_rel 71dc053_c18_rel 71dc053_c19_rel 71dc053_c20_rel 71dc053_c21_rel; do
  mkdir -p "$X/results/trustframe_check/$lab"
  $gssh "$g" "cd ~/$gd && rm -rf dumps/tf_$lab && mkdir -p dumps/tf_$lab && sudo env LIBBPF_ENABLE_EPASS=1 LIBBPF_EPASS_GOPT=${EVAL_EPASS_GOPT:-trustframe} LIBBPF_EPASS_DUMP_DIR=\$PWD/dumps/tf_$lab ./bin/ytload-epass -S tracexec_config.follow_fork=1 objs/$lab/tracexec_system.bpf.o > /dev/null 2>&1; sudo chown -R \$USER dumps/tf_$lab"
  $gscp "$g" -r ":~/$gd/dumps/tf_$lab/." "$X/results/trustframe_check/$lab/"
  $gssh "$g" "bash ~/$gd/guest/load-object.sh ytload-stock $lab > /dev/null 2>&1"   # refresh the logs of the ORIGINAL (the hook runs overwrite them)
  for p in sys_execve sys_execveat compat_sys_execve compat_sys_execveat; do
    $gssh "$g" "grep -h '^stack depth' ~/$gd/logs/$lab/$p.log" > "$X/results/trustframe_check/$lab/$p.depth"
  done
done
