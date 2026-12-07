#!/usr/bin/env bash
# usage: finish-guest.sh <guest>     (guest = the one that ran the search, e.g. g612d | g66b | g6666) after its search batch (tune/r1) has finished
# 1. collect the search outputs -> $X/results/tune.<guest>.csv (commit a copy as results/tune.<guest>.csv) and one popt env file per object -> guest;
#    the debug objects (search outdir tune/dbg, guest/tune.sh dbg ... -- <debug labels>) -> tune.<guest>.dbg.csv;
# 2. hook-path load of the tuned popts (step 3c, release objects; step3c.dbg.<guest>.txt for the debug objects);  3. behaviour runs of the repaired objects (ytrun-epass) -> $X/results/behaviour/<guest>/
# X = $EVAL_COST_WORK/tracexec/ (default $EVAL_RAW/cost/tracexec/). Needs ytrun (see ../README.md: its source is not included).
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../../../env.sh"
gssh="$EVAL_ROOT/kernels/gssh"; gscp="$EVAL_ROOT/kernels/gscp"
g=$1
X="${EVAL_COST_WORK:-$EVAL_RAW/cost}/tracexec"; gd="$EVAL_GUEST_DIR/cost/tracexec"
mkdir -p "$EVAL_TMP" "$X/results/tune/$g" "$X/popts/$g" "$X/results/behaviour/$g" "$X/results/raw"
$gssh "$g" "cd ~/$gd/tune/r1 && tar -cf - *.txt" | tar -xf - -C "$X/results/tune/$g"
python3 -I "$here/collect_tune.py" "$X/results/tune/$g" "$X/results/tune.$g.csv"
python3 -I "$here/mk_popt_env.py" "$X/results/tune.$g.csv" "$X/popts/$g"
if $gssh "$g" "test -d ~/$gd/tune/dbg"; then
  mkdir -p "$X/results/tune/$g/dbg"
  $gssh "$g" "cd ~/$gd/tune/dbg && tar -cf - *.txt" | tar -xf - -C "$X/results/tune/$g/dbg"
  python3 -I "$here/collect_tune.py" "$X/results/tune/$g/dbg" "$X/results/tune.$g.dbg.csv"
  python3 -I "$here/mk_popt_env.py" "$X/results/tune.$g.dbg.csv" "$X/popts/$g"
fi
tar -C "$X/popts/$g" -cf "$EVAL_TMP/popts.$g.tar" .
$gscp "$g" "$EVAL_TMP/popts.$g.tar" ":~/$gd/" && $gssh "$g" "cd ~/$gd && rm -rf popts && mkdir -p popts && tar -xf popts.$g.tar -C popts"
REL=$(ls "$EVAL_OBJS/tracexec" | grep _rel | tr '\n' ' ')
: > "$X/results/raw/step3c.$g.txt"
for lab in $REL; do
  echo "### OBJ $lab guest=$g loader=ytload-epass(tuned)" >> "$X/results/raw/step3c.$g.txt"
  $gssh "$g" "bash ~/$gd/guest/load-tuned.sh ytload-epass $lab popts/$lab.env" >> "$X/results/raw/step3c.$g.txt" 2>&1
done
DBG=$(ls "$EVAL_OBJS/tracexec" | grep _debug | tr '\n' ' ')
: > "$X/results/raw/step3c.dbg.$g.txt"
for lab in $DBG; do
  echo "### OBJ $lab guest=$g loader=ytload-epass(tuned)" >> "$X/results/raw/step3c.dbg.$g.txt"
  $gssh "$g" "bash ~/$gd/guest/load-tuned.sh ytload-epass $lab popts/$lab.env" >> "$X/results/raw/step3c.dbg.$g.txt" 2>&1
done
$gssh "$g" "cd ~/$gd && rm -rf ev && mkdir -p ev"
for lab in $REL; do
  $gssh "$g" "bash ~/$gd/guest/behaviour.sh rep.$lab $lab epass popts/$lab.env" >> "$X/results/behaviour/$g/run.log" 2>&1
  $gssh "$g" "bash ~/$gd/guest/behaviour.sh orig.$lab $lab stock" >> "$X/results/behaviour/$g/run.log" 2>&1
done
$gssh "$g" "cd ~/$gd/ev && tar -cf - *" | tar -xf - -C "$X/results/behaviour/$g"
echo finished "$g"
