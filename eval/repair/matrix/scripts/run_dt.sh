#!/usr/bin/env bash
# Differential test, reference-build style, in a guest: the reference build of a program (stock loader) against the candidate
# (the configuration's build through ePass), per listed program.
# usage: run_dt.sh <name>      (needs $OUT/results/dt_list_<name>.txt and $EVAL_TMP/dt_pkg_<name>.tgz from dt_prepare.py)
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
name=$1; GD=$GD/dt
g() { "$GSSH" "$GUEST" "$@"; }
g "mkdir -p ~/$GD/bin ~/$GD/inputs ~/$GD/res && rm -rf ~/$GD/objs && mkdir -p ~/$GD/objs"
"$GSCP" "$GUEST" "$EVAL_TOOLS/bin/difftest-stock" "$REPAIR/guest/dtrun.py" :~/$GD/bin/
"$GSCP" "$GUEST" "$EVAL_TOOLS/bin/difftest-epass" :~/$GD/bin/difftest-epass
"$GSCP" "$GUEST" "$REPAIR"/difftest/inputs/*.txt :~/$GD/inputs/
"$GSCP" "$GUEST" "$EVAL_TMP/dt_pkg_$name.tgz" "$OUT/results/dt_list_$name.txt" :~/$GD/
g "cd ~/$GD && tar -C objs -xzf dt_pkg_$name.tgz && chmod +x bin/*"
g "cd ~/$GD && sudo python3 bin/dtrun.py dt_list_$name.txt res/dt_$name.txt"
"$GSCP" "$GUEST" :~/$GD/res/dt_$name.txt "$OUT/results/raw/dt_$name.txt"
g "cd ~/$GD && rm -rf objs"
wc -l "$OUT/results/raw/dt_$name.txt"
