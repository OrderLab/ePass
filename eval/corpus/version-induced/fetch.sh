#!/usr/bin/env bash
# fetch.sh : the mainline kernel history, used only to read commit metadata (title, date, first release containing a commit).
# A blobless bare clone: commits and tags, no file contents. Nothing from it is built or run.
# The research of results/clusters_commits.tsv used a clone made on 2026-12-01 (HEAD 693c2e04e3f1d4c59af236e1211b7b8cb165a790,
# tags up to v7.4-rc5). A later clone also contains these commits; the "first release" column does not change for commits that are
# already in a release.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
url=https://github.com/torvalds/linux.git
dst="$EVAL_THIRD_PARTY/linux-mainline.git"
mkdir -p "$EVAL_THIRD_PARTY"
if [ ! -d "$dst" ]; then
  git clone --bare --filter=blob:none "$url" "$dst"
else
  git -C "$dst" fetch --quiet --tags origin
fi
n=$(git -C "$dst" tag -l 'v[67].[0-9]*' | wc -l)
echo "mainline history at $dst: $n v6/v7 tags; newest commit $(git -C "$dst" log -1 --format='%H %cd' --date=short)"
# the commits named in the table must all be present:
"${EVAL_PYTHON:-python3}" -I "$EVAL_ROOT/corpus/version-induced/scripts/verify_research.py" | tail -1
