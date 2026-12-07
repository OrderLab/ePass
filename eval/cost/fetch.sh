#!/usr/bin/env bash
# fetch.sh: download the third-party inputs of cost/ (see third-party.tsv) and verify them. Nothing downloaded is executed or built here.
#   - kernel tarballs 6.6.63 6.6.66 6.6.70 6.14.11 6.15.11 6.17.13 (+ 6.18.66, 7.2.8 if missing): sha256 against the values below, unpacked into $EVAL_KSRC
#   - the tracexec repository (git clone into $EVAL_THIRD_PARTY/tracexec) and the three commits the case study uses
#   - libbpf-sys 1.5.0 / 1.4.5 crates: only libbpf/src/*.h are extracted into $EVAL_DOWNLOADS/tracexec/libbpf-<version>/bpf/
# usage: fetch.sh [kernels|tracexec|headers]...   (default: all)
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../env.sh"
mkdir -p "$EVAL_KDL" "$EVAL_KSRC" "$EVAL_THIRD_PARTY" "$EVAL_DOWNLOADS/tracexec"

fetch_kernel() {   # version sha256
  local v=$1 want=$2 major=${1%%.*} f="$EVAL_KDL/linux-$1.tar.xz"
  if [ ! -f "$f" ]; then curl --fail --location --silent --show-error -o "$f" "https://cdn.kernel.org/pub/linux/kernel/v$major.x/linux-$v.tar.xz"; fi
  echo "$want  $f" | sha256sum -c - || { echo "sha256 mismatch for $f: refusing to continue" >&2; exit 1; }
  [ -d "$EVAL_KSRC/linux-$v" ] || xz -dc "$f" | tar -x -C "$EVAL_KSRC"
}
fetch_crate() {    # version sha256
  local v=$1 want=$2 f="$EVAL_DOWNLOADS/tracexec/libbpf-sys-$1.crate" short=${1%%+*}
  if [ ! -f "$f" ]; then curl --fail --location --silent --show-error -o "$f" "https://static.crates.io/crates/libbpf-sys/libbpf-sys-$v.crate"; fi
  echo "$want  $f" | sha256sum -c - || { echo "sha256 mismatch for $f: refusing to continue" >&2; exit 1; }
  local d="$EVAL_DOWNLOADS/tracexec/libbpf-$short/bpf"; mkdir -p "$d"
  for h in bpf.h bpf_core_read.h bpf_endian.h bpf_helper_defs.h bpf_helpers.h bpf_tracing.h btf.h libbpf.h libbpf_common.h usdt.bpf.h; do
    tar -xzf "$f" -O "libbpf-sys-$v/libbpf/src/$h" > "$d/$h"
  done
}
what=("$@"); [ ${#what[@]} -gt 0 ] || what=(kernels tracexec headers)
for w in "${what[@]}"; do
  case $w in
  kernels)
    fetch_kernel 6.6.63  d1054ab4803413efe2850f50f1a84349c091631ec50a1cf9e891d1b1f9061835
    fetch_kernel 6.6.66  9d757937c4661c2f512c62641b74ef74eff9bb13dc5dbcbaaa108c21152f1e52
    fetch_kernel 6.6.70  84d23ee07fb26febbcb6d1295ba15efdc67ac382b4137b2c8853146c10fd2f97
    fetch_kernel 6.14.11 3f1ccd0a6dc9c9777cb6fcef357c77e4a2386c84c52b6d5bbcda79c16af33b1b
    fetch_kernel 6.15.11 89ab469fc35bd9cbc6c5bf4e5cb802581806d5cbc14fb47e5c9edcc477e65d93
    fetch_kernel 6.17.13 116802dc3ad1646163cc6ffe9bddba24a8069b569135ec0523cd799064f2edb9
    fetch_kernel 6.18.66 ec20b4abccab56c0656ae93aa869d650b3436edb6a88cf557b66fb44911811a9
    fetch_kernel 7.2.8   12e8d5a973d1ad7c5a5c69882e4022b131ed715db7003fdcd760ddf8c3e51941 ;;
  tracexec)
    [ -d "$EVAL_THIRD_PARTY/tracexec/.git" ] || git clone --quiet https://github.com/kxxt/tracexec "$EVAL_THIRD_PARTY/tracexec"
    for c in de253446209c4ede28d1c43eb844ab228c5142c0 e50de2fce440367ec3daae70bb014104a4dbba08 71dc053aa68bbc3d20446e1083c660b558706b7a; do
      git -C "$EVAL_THIRD_PARTY/tracexec" cat-file -e "$c^{commit}" || { echo "commit $c missing in the tracexec clone" >&2; exit 1; }
    done ;;
  headers)
    fetch_crate "1.5.0+v1.5.0" 2d8306b516a70a129cb6afed17c1e51e162d35aadfcc6339364addcebe32de90
    fetch_crate "1.4.5+v1.4.5" 5cabee52b6f7e73308d6fd4f8e6bbbdcb97670f49f6e581c5897e4d2410b6019 ;;
  *) echo "unknown target $w" >&2; exit 2 ;;
  esac
done
