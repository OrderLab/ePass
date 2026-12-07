#!/usr/bin/env bash
# firstrel.sh <commit> : first mainline release tag (vX.Y, not -rc) that contains the commit
# Reads the bare mainline clone made by fetch.sh ($EVAL_THIRD_PARTY/linux-mainline.git).
set -eu
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
cd "$EVAL_THIRD_PARTY/linux-mainline.git"
for t in $(git tag -l "v[67].[0-9]*" | grep -E "^v[67]\.[0-9]+$" | sort -V); do
  git rev-parse -q --verify "refs/tags/$t^{commit}" >/dev/null || continue
  if git merge-base --is-ancestor "$1" "$t" 2>/dev/null; then echo $t; exit 0; fi
done
echo none
