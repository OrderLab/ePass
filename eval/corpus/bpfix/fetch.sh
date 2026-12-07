#!/usr/bin/env bash
# fetch.sh : fetch the BPFix repository at the commit the measurements used and unpack its empirical fixtures
# (235 reproduced rejections: prog.o + replay-verifier.log per case) to $EVAL_THIRD_PARTY/bpfix-fixtures/.
# The checkout and the archive are data: nothing in them is executed; the archive is checked against its sha256 and unpacked
# with tar's default path safety (no absolute names, no '..').
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
url=https://github.com/eunomia-bpf/bpfix
commit=ac8f2f5a58367045bdf829c897fd2f4d6ebd77b0
sha=a074ae17ba8b3bc9fec78477eb9b15bd035fb827ab14d8ccccb17df9faff7294     # bpfix-empirical/empirical-fixtures.tar.gz
dst="$EVAL_THIRD_PARTY/bpfix"; fix="$EVAL_THIRD_PARTY/bpfix-fixtures"
mkdir -p "$EVAL_THIRD_PARTY"
[ -d "$dst/.git" ] || git clone --no-checkout "$url" "$dst"
git -C "$dst" fetch --quiet origin "$commit" 2>/dev/null || true
git -C "$dst" checkout --quiet --detach "$commit"
[ "$(git -C "$dst" rev-parse HEAD)" = "$commit" ] || { echo "fetch.sh: wrong commit" >&2; exit 1; }
got=$(sha256sum "$dst/bpfix-empirical/empirical-fixtures.tar.gz" | cut -d' ' -f1)
[ "$got" = "$sha" ] || { echo "fetch.sh: fixtures archive sha256 $got, expected $sha" >&2; exit 1; }
mkdir -p "$fix"
tar --extract --gzip --no-same-owner --file "$dst/bpfix-empirical/empirical-fixtures.tar.gz" --directory "$fix"
n=$(find "$fix/bpfix-bench/cases" -name prog.o | wc -l)
echo "bpfix at $commit; $n fixture objects in $fix (expected 235)"
[ "$n" -eq 235 ] || { echo "fetch.sh: unexpected number of fixtures" >&2; exit 1; }
