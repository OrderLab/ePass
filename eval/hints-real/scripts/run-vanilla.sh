#!/usr/bin/env bash
# run-vanilla.sh GUEST RUN...: the objects of the pipeline runs $HINTS_REAL_WORK/raw/RUN-* (the original object and the
# one with the section) loaded on an unmodified 6.12.120 guest (kernels/vm.sh); output
# $HINTS_REAL_WORK/raw/vanilla-GUEST/van.txt. Uses only ~/$EVAL_GUEST_DIR/hints-real in the guest.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
w=$HINTS_REAL_WORK g=$1; shift
st=$(mktemp -d "$w/tmp/van.XXXXXX"); trap 'rm -rf "$st"' EXIT
mkdir -p "$st/o" "$st/objs"
for r in "$@"; do
    cp "$w/stage-$r/o/"* "$st/o/"
    cp "$w/raw/$r/out/objs/"*.o "$st/objs/"
    cat "$w/stage-$r/jobs.txt" >> "$st/jobs.txt"
done
cp "$w/bin/hpload" "$w/bin/hpload-stock" "$(dirname "${BASH_SOURCE[0]}")/../vm/guest-vanilla.sh" "$st/"
tar -C "$st" -czf "$w/tmp/van.tgz" .
d=$EVAL_GUEST_DIR/hints-real
"$EVAL_ROOT/kernels/gssh" "$g" "rm -rf ~/$d && mkdir -p ~/$d"
"$EVAL_ROOT/kernels/gscp" "$g" "$w/tmp/van.tgz" ":$d/"
"$EVAL_ROOT/kernels/gssh" "$g" "cd ~/$d && tar xzf van.tgz && sudo sh ./guest-vanilla.sh && uname -r"
mkdir -p "$w/raw/vanilla-$g"
"$EVAL_ROOT/kernels/gscp" "$g" ":$d/van.txt" "$w/raw/vanilla-$g/van.txt"
