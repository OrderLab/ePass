#!/usr/bin/env bash
# fetch-kernels.sh [version...]: download, verify and unpack vanilla kernel sources listed in kernels.tsv.
# Default versions: $EVAL_KVER_6_12 and $EVAL_KVER_6_6. Everything lands under $EVAL_KDL (tarballs) and $EVAL_KSRC (sources).
#
# Verification, all of which must pass:
#   1. sha256sums.asc of the release directory is verified with the kernel.org checksum autosigner key (fetched by WKD into a
#      private GNUPGHOME; its fingerprint is pinned below and compared before the key is trusted for this check),
#   2. the tarball's sha256 equals the line in that signed list,
#   3. the tarball's sha256 equals the one pinned in kernels.tsv,
#   4. linux-<v>.tar.sign verifies over the decompressed tar with the stable-kernel maintainer's key (fingerprint pinned).
# The autosigner and maintainer keys are not web-of-trust certified; trust rests on the HTTPS/WKD origin plus the pinned
# fingerprints and sha256 values.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

AUTOSIGNER_FPR=B8868C80BA62A1FFFAF5FDA9632D3A06589DA6B1     # Kernel.org checksum autosigner <autosigner@kernel.org>
GKH_FPR=647F28654894E3BD457199BE38DBBDC86092693E            # Greg Kroah-Hartman <gregkh@kernel.org>
export GNUPGHOME="${EVAL_GNUPGHOME:-$EVAL_KERNELS/gnupg}"

die() { echo "fetch-kernels.sh: $*" >&2; exit 1; }
[[ $# -gt 0 ]] || set -- "$EVAL_KVER_6_12" "$EVAL_KVER_6_6"
mkdir -p "$EVAL_KDL" "$EVAL_KSRC" "$GNUPGHOME"; chmod 700 "$GNUPGHOME"

have_key() { local fprs; fprs=$(gpg --with-colons --fingerprint "$1" 2>/dev/null | awk -F: '$1=="fpr"{print $10}') || true; grep -qx "$2" <<<"$fprs"; }
get_key() {  # <mail> <fingerprint>
    have_key "$1" "$2" || gpg --quiet --auto-key-locate clear,nodefault,wkd --locate-keys "$1" >/dev/null 2>&1 || true
    have_key "$1" "$2" || die "key for $1 with fingerprint $2 not available (WKD lookup failed or returned another key)"
}
get_key autosigner@kernel.org "$AUTOSIGNER_FPR"
get_key gregkh@kernel.org "$GKH_FPR"

for v in "$@"; do
    row=$(awk -F'\t' -v v="$v" '$1 == v' "$here/kernels.tsv") || true
    [[ -n $row ]] || die "version $v is not listed in kernels.tsv"
    IFS=$'\t' read -r _ url pinned sigurl _ <<<"$row"
    dir=${url%/*}
    tar=$EVAL_KDL/linux-$v.tar.xz
    [[ -s $tar ]] || { curl --fail --location --retry 3 -o "$tar.part" "$url" && mv "$tar.part" "$tar"; }
    [[ -s $EVAL_KDL/linux-$v.tar.sign ]] || curl --fail --location --retry 3 -o "$EVAL_KDL/linux-$v.tar.sign" "$sigurl"
    sums=$EVAL_KDL/sha256sums-${dir##*/}.asc
    curl --fail --location --retry 3 -o "$sums" "$dir/sha256sums.asc"

    out=$(gpg --verify "$sums" 2>&1) || die "sha256sums.asc: signature check failed ($sums)"
    grep -q "Good signature from \"Kernel.org checksum autosigner" <<<"$out" || die "sha256sums.asc: no good signature by the autosigner"
    grep -qi "${AUTOSIGNER_FPR: -16}" <<<"$out" || die "sha256sums.asc: not signed by the pinned autosigner key"
    signed=$(gpg --decrypt "$sums" 2>/dev/null | awk -v f="linux-$v.tar.xz" '$2 == f {print $1}')
    [[ -n $signed ]] || die "linux-$v.tar.xz is not in the signed list $sums"
    got=$(sha256sum "$tar" | cut -d' ' -f1)
    [[ $got == "$signed" ]] || die "sha256 of $tar ($got) differs from the signed list ($signed)"
    [[ $got == "$pinned" ]] || die "sha256 of $tar ($got) differs from kernels.tsv ($pinned)"

    out=$(xz -dc "$tar" | gpg --verify "$EVAL_KDL/linux-$v.tar.sign" - 2>&1) || die "linux-$v.tar.sign: signature check failed"
    grep -q "Good signature" <<<"$out" || die "linux-$v.tar.sign: no good signature"
    grep -qi "${GKH_FPR: -16}" <<<"$out" || die "linux-$v.tar.sign: not signed by the pinned maintainer key"
    echo "linux-$v: sha256 $got, signatures ok"

    [[ -d $EVAL_KSRC/linux-$v ]] || tar -C "$EVAL_KSRC" -xf "$tar"
done
