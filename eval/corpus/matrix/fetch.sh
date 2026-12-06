#!/usr/bin/env bash
# fetch.sh: fetch the third-party source checkouts of the matrix corpus into $EVAL_THIRD_PARTY at the pinned commits listed in
# third-party.tsv (rows whose how_fetched is "git"), and refuse to continue if a checkout is not at the pinned commit.
# Kernel tarballs are fetched and verified by the kernels/ scripts; compilers come from the distribution (rows "apt").
# usage: fetch.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
mkdir -p "$EVAL_THIRD_PARTY"
while IFS=$'\t' read -r name url ref sha256 licence used how; do
  [ "$name" = name ] && continue
  [ "$how" = git ] || continue
  dest=$EVAL_THIRD_PARTY/$name
  if [ ! -d "$dest/.git" ]; then
    git clone --quiet "$url" "$dest"
  fi
  git -C "$dest" -c advice.detachedHead=false checkout --quiet "$ref"
  got=$(git -C "$dest" rev-parse HEAD)
  if [ "$got" != "$ref" ]; then
    echo "fetch.sh: $name is at $got, expected $ref" >&2
    exit 1
  fi
  echo "$name $got"
done < "$here/third-party.tsv"
# sources must be the ones the manifests were made from
MATRIX_RUN=${MATRIX_RUN:-6.12} "${EVAL_PYTHON:-python3}" -I -B "$here/scripts/verify_sources.py" || {
  echo "fetch.sh: some sources differ from the manifest (see above); kernel trees may be missing, run kernels/ first" >&2; exit 1; }
