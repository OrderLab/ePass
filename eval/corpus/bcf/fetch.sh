#!/usr/bin/env bash
# fetch.sh : fetch the BCF dataset (objects only are used) into $EVAL_THIRD_PARTY/bcf-dataset at the commit the measurements used.
# The checkout is data: nothing in it is executed.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
url=https://github.com/SunHao-0/BCF.git
commit=46359113d0dab666ecd6859a77395b6507118f36
dst="$EVAL_THIRD_PARTY/bcf-dataset"
mkdir -p "$EVAL_THIRD_PARTY"
if [ ! -d "$dst/.git" ]; then
  git clone --no-checkout "$url" "$dst"
fi
git -C "$dst" fetch --quiet origin "$commit" 2>/dev/null || true
git -C "$dst" checkout --quiet --detach "$commit"
got=$(git -C "$dst" rev-parse HEAD)
[ "$got" = "$commit" ] || { echo "fetch.sh: checked out $got, expected $commit" >&2; exit 1; }
n=$(find "$dst/bpf-progs" -name '*.o' -type f | wc -l)
echo "bcf-dataset at $got: $n object files (expected 1588)"
[ "$n" -eq 1588 ] || { echo "fetch.sh: unexpected number of objects" >&2; exit 1; }
