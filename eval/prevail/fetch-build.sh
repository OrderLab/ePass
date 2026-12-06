#!/usr/bin/env bash
# fetch-build.sh : fetch PREVAIL (the eBPF verifier used by eBPF for Windows) at a pinned commit, with the two submodules the CLI needs,
# fetch Boost headers, and build the CLI. Everything is third-party and is downloaded, never committed here (see third-party.tsv).
# Needs: git, cmake, ninja, a C++23 compiler (built with GCC 15.2, CMake 4.2.3, Ninja), network access (GitHub; the build itself
# fetches GSL v4.2.2 through CMake FetchContent). The build takes about a minute.
# Output: $EVAL_PREVAIL (default $EVAL_TOOLS/bin/prevail). PREVAIL runs programs through its own model of the kernel; it loads nothing.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../env.sh"
PREVAIL_WORK="${PREVAIL_WORK:-$EVAL_WORK/prevail}"
EVAL_PREVAIL="${EVAL_PREVAIL:-$EVAL_TOOLS/bin/prevail}"
SRC="$EVAL_THIRD_PARTY/prevail"
BUILD="$PREVAIL_WORK/build"
DEPS="$PREVAIL_WORK/deps"

PREVAIL_URL=https://github.com/vbpf/prevail
PREVAIL_COMMIT=1c934179b65cc01a871f34aabb8ad9dcd4b77400
LIBBTF_COMMIT=505214bca550fcf27a4b564056d8f9d8f68cc766          # external/libbtf       (github.com/microsoft/libbtf)
BPFCONF_COMMIT=5feac6e60e177e543524344c381f70ee1e4169d0         # external/bpf_conformance (github.com/microsoft/bpf-conformance)
ELFIO_COMMIT=660e90514a2e80fba1c55f2cee07bbeda3d1c601           # external/bpf_conformance/external/elfio (github.com/serge1/ELFIO)
BOOST_URL=https://github.com/boostorg/boost/releases/download/boost-1.87.0/boost-1.87.0-cmake.tar.xz
BOOST_SHA256=7da75f171837577a52bbf217e17f8ea576c7c246e4594d617bfde7fafd408be5

die() { echo "fetch-build.sh: $*" >&2; exit 1; }
check_commit() {   # check_commit DIR EXPECTED
    local got; got=$(git -C "$1" rev-parse HEAD)
    [ "$got" = "$2" ] || die "$1 is at $got, expected $2"
}

mkdir -p "$EVAL_THIRD_PARTY" "$EVAL_DOWNLOADS" "$DEPS" "$(dirname "$EVAL_PREVAIL")"

# 1. PREVAIL at the pinned commit; only the submodules needed to build the CLI (not ebpf-samples, which holds test data)
[ -d "$SRC/.git" ] || git clone "$PREVAIL_URL" "$SRC"
git -C "$SRC" checkout --quiet "$PREVAIL_COMMIT"
check_commit "$SRC" "$PREVAIL_COMMIT"
git -C "$SRC" submodule update --init external/libbtf external/bpf_conformance
git -C "$SRC/external/bpf_conformance" submodule update --init external/elfio
check_commit "$SRC/external/libbtf" "$LIBBTF_COMMIT"
check_commit "$SRC/external/bpf_conformance" "$BPFCONF_COMMIT"
check_commit "$SRC/external/bpf_conformance/external/elfio" "$ELFIO_COMMIT"

# 2. Boost headers (PREVAIL uses boost/endian, boost/container/flat_map and boost/dynamic_bitset): the CMake release tarball,
#    with every libs/*/include/boost merged into one include directory
tarball="$EVAL_DOWNLOADS/boost-1.87.0-cmake.tar.xz"
[ -f "$tarball" ] || curl -fL -o "$tarball" "$BOOST_URL"
echo "$BOOST_SHA256  $tarball" | sha256sum -c - || die "Boost tarball checksum mismatch"
if [ ! -d "$DEPS/boost-include/boost" ]; then
    mkdir -p "$DEPS/boost" "$DEPS/boost-include/boost"
    tar -xf "$tarball" -C "$DEPS/boost" --strip-components=1
    find "$DEPS/boost/libs" -type d -path '*/include/boost' -prune -print0 |
        while IFS= read -r -d '' d; do cp -a "$d"/. "$DEPS/boost-include/boost/"; done
fi

# 3. build the CLI (default options of the shipped tool: 512-byte stack x 8 frames, 256 inlined calls, no --strict)
cmake -S "$SRC" -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=Release -Dprevail_ENABLE_TESTS=OFF -DBOOST_HEADERS_DIR="$DEPS/boost-include"
cmake --build "$BUILD" --target prevail-cli -j"${JOBS:-4}"
cp "$SRC/bin/prevail" "$EVAL_PREVAIL"
"$EVAL_PREVAIL" --version
