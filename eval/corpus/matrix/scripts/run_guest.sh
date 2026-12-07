#!/usr/bin/env bash
# Verify the objects of one configuration in a guest (Linux 6.12.120 by default; 6.6.163 with MATRIX_RUN=6.6)
# with the stock veristat (libbpf 1.8).
# usage: run_guest.sh <cfg> <tag> [filterfile] [extra vrun args...]
#   cfg    = $OBJS/<cfg>   (ref, c21-O0, ...)
#   tag    = result name:  $WORK/results/raw/<cfg>.<tag>.{csv,trace,faillog,crash,trace2,openfail}  (the matrix uses tag "stock";
#            the unfiltered reference run uses "stock.all")
#   filter = "obj.bpf.o/prog" lines; only those objects are shipped and only those programs processed ("" = all)
# Runs detached in the guest (nohup) and polls, so that an ssh drop does not kill a long run.
# Environment: MATRIX_RUN (6.12|6.6), GUEST (default g612a for 6.12, g66 for 6.6).
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
cfg=$1; tag=$2; filter=${3:-}; shift; shift; shift || true
extra="$*"
RUN=${MATRIX_RUN:-6.12}
case $RUN in 6.12) GUEST=${GUEST:-g612a};; 6.6) GUEST=${GUEST:-g66};; *) echo "run_guest.sh: MATRIX_RUN must be 6.12 or 6.6" >&2; exit 2;; esac
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
W=$EVAL_RAW/matrix/$RUN
OBJS=$EVAL_OBJS; [ "$RUN" = 6.12 ] || OBJS=$EVAL_OBJS/kernel-$RUN
GD='~/'$EVAL_GUEST_DIR/matrix                      # directory in the guest (expanded by the guest's shell)
g() { "$EVAL_ROOT/kernels/gssh" "$GUEST" "$@"; }
gcp() { "$EVAL_ROOT/kernels/gscp" "$GUEST" "$@"; }
mkdir -p "$W/results/raw" "$EVAL_TMP"
g "mkdir -p $GD/bin $GD/objs $GD/res"
gcp "$EVAL_VERISTAT" "$HERE/guest/vrun.py" :$GD/bin/
tmp=$EVAL_TMP/matrix-$cfg-$tag
if [ -n "$filter" ]; then
  cut -d/ -f1 "$filter" | sort -u > "$tmp.objs"
  (cd "$OBJS" && while read -r o; do [ -e "$cfg/$o" ] && echo "$cfg/$o"; done < "$tmp.objs") > "$tmp.list"
  tar -C "$OBJS" -czf "$tmp.tgz" -T "$tmp.list"
else
  tar -C "$OBJS" -czf "$tmp.tgz" "$cfg"
fi
gcp "$tmp.tgz" :$GD/pkg.tgz
rm -f "$tmp.tgz" "$tmp.objs" "$tmp.list"
g "cd $GD && rm -rf objs/$cfg && tar -C objs -xzf pkg.tgz && rm pkg.tgz && rm -f res/$cfg.$tag.* "
fargs=""
if [ -n "$filter" ]; then
  gcp "$filter" :$GD/res/$cfg.$tag.filter
  fargs="--filter res/$cfg.$tag.filter"
fi
g "cd $GD && chmod +x bin/$(basename "$EVAL_VERISTAT") && nohup sudo sh -c 'python3 bin/vrun.py bin/$(basename "$EVAL_VERISTAT") objs/$cfg res/$cfg.$tag $fargs $extra > res/$cfg.$tag.runlog 2>&1; echo \$? > res/$cfg.$tag.done' > /dev/null 2>&1 &"
sleep 3
while true; do
  if g "test -e $GD/res/$cfg.$tag.done" 2>/dev/null; then break; fi
  sleep 10
done
for s in csv trace faillog crash trace2 openfail runlog done; do
  gcp :$GD/res/$cfg.$tag.$s "$W/results/raw/" 2>/dev/null || true
done
g "cd $GD && rm -rf objs/$cfg"
cat "$W/results/raw/$cfg.$tag.runlog"
ls -la "$W"/results/raw/"$cfg.$tag".*
