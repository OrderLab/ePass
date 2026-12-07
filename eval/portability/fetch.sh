#!/usr/bin/env bash
# Fetch what the portability measurements need and that is not ours (nothing is fetched by any other script):
#   - six Debian/Ubuntu cloud images, each booted with the kernel it ships (checked against the vendor checksum list)
#   - bcc and libbpf-bootstrap at the commits used for the corpus (checked with git rev-parse)
# Kernel sources (the 7.2.8 tree whose selftests are compiled, the 6.x trees) come from kernels/fetch.sh.
# usage: fetch.sh [images|sources|all]       default: all
# The "latest" image URLs move: Debian and Ubuntu replace these images from time to time. The images used for the recorded results are
# described in third-party.tsv (checksum of the file used and `uname -r` of the kernel inside); if the vendor list now names a
# different file this script still verifies against the vendor list but prints a warning, and the kernel in the guest may differ.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../env.sh"
IMG=${PORT_DIST_IMAGES:-$EVAL_DOWNLOADS/dist-images}
mkdir -p "$IMG" "$EVAL_THIRD_PARTY"

fetch_image() { # name url sumsurl algo recorded-sum expected-uname
    local name=$1 url=$2 sums=$3 algo=$4 rec=$5 un=$6
    [[ -s "$IMG/$name.sums" ]] || curl -sfL --retry 3 "$sums" -o "$IMG/$name.sums"
    local fname; fname=$(basename "$url")
    local sum; sum=$(awk -v f="$fname" '$2==f || $2=="*"f {print $1; exit}' "$IMG/$name.sums")
    [[ -n "$sum" ]] || { echo "no checksum for $fname in the vendor list"; return 1; }
    if [[ ! -s "$IMG/$name.base" ]]; then
        curl -sfL --retry 3 "$url" -o "$IMG/$name.part"
        echo "$sum  $IMG/$name.part" | "${algo}sum" --check --status || { echo "CHECKSUM FAIL $name"; return 1; }
        mv "$IMG/$name.part" "$IMG/$name.base"; chmod a-w "$IMG/$name.base"
    fi
    echo "$sum  $IMG/$name.base" | "${algo}sum" --check --status && echo "verified $name ($algo $sum) from $url"
    [[ "$sum" == "$rec" ]] || echo "WARNING: $name is not the image of the recorded results (recorded $algo $rec); expect kernel $un only if the vendor kept it"
}

images() {
    local U=https://cloud-images.ubuntu.com/releases D=https://cloud.debian.org/images/cloud
    fetch_image u2004 $U/focal/release/ubuntu-20.04-server-cloudimg-amd64.img $U/focal/release/SHA256SUMS sha256 18f2977d77dfea1b74aee14533bd21c34f789139e949c57023b7364894b7e5e9 5.4.0-216-generic &
    fetch_image d11 $D/bullseye/latest/debian-11-generic-amd64.qcow2 $D/bullseye/latest/SHA512SUMS sha512 9f2b86f7f3f58c3ad418dcbe4aadd4a1f37159100f31a94203d22416f8a57f715e974248914b45fd6c636e1e7afe0f8c853aac3ec1dd85e27f401ed5b99b9c19 5.10.0-46-amd64 &
    fetch_image u2204 $U/jammy/release/ubuntu-22.04-server-cloudimg-amd64.img $U/jammy/release/SHA256SUMS sha256 77d19e53656f87c95f1f6c6be59c789083b3f77fa08f9d88011ee04085c61f87 5.15.0-203-generic &
    fetch_image d12 $D/bookworm/latest/debian-12-generic-amd64.qcow2 $D/bookworm/latest/SHA512SUMS sha512 2be00f35e3004397f884aa62727c6e5821a4e1977ea11fd6d981b9478c9b33244251fa9fed664b2801407757459ec6f34f48b677c602adb84facbb0b243e6159 6.1.0-57-amd64 &
    wait
    fetch_image u2404 $U/noble/release/ubuntu-24.04-server-cloudimg-amd64.img $U/noble/release/SHA256SUMS sha256 04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94 6.8.0-147-generic &
    fetch_image d13 $D/trixie/latest/debian-13-generic-amd64.qcow2 $D/trixie/latest/SHA512SUMS sha512 34df5beb4e112480ee30c205083cc0890ca2b9f27471b15dcf183799c3c5a547ce0b5fa75fcf1447a353ba077a9da1fee2820ef147027a977c57ffc3f8fe7af0 6.12.118+deb13-amd64 &
    wait
}

git_at() { # dir url commit
    local dir=$EVAL_THIRD_PARTY/$1 url=$2 commit=$3
    [[ -d "$dir/.git" ]] || git clone --no-recurse-submodules "$url" "$dir"
    git -C "$dir" checkout -q "$commit"
    [[ "$(git -C "$dir" rev-parse HEAD)" == "$commit" ]] || { echo "commit mismatch in $dir"; return 1; }
    echo "$1 at $commit"
}

sources() {
    git_at bcc https://github.com/iovisor/bcc.git 329c4922402e3963f6ecff947a22e4d8df423d6c
    git_at libbpf-bootstrap https://github.com/libbpf/libbpf-bootstrap.git ac021d82163db8e29374e31befd6cac013f562f9
    [[ -d "$EVAL_KSRC/linux-$EVAL_KVER_7_2/tools/testing/selftests/bpf" ]] || echo "NOTE: $EVAL_KSRC/linux-$EVAL_KVER_7_2 missing: run kernels/fetch.sh (the selftests subset is compiled from that tree)"
}

case "${1:-all}" in
  images) images ;;
  sources) sources ;;
  all) images; sources ;;
  *) echo "usage: fetch.sh [images|sources|all]" >&2; exit 2 ;;
esac
