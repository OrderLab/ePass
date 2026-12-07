#!/usr/bin/env bash
# matrix.sh <step> [args]: the steps of one matrix run, in order. MATRIX_RUN=6.12 (default) or 6.6 selects the kernel.
#   tools                       build libbpf 1.8 and the stock veristat (build-tools.sh)
#   sources                     clone the pinned third-party sources and check every source against the manifest (fetch.sh)
#   includes                    assemble the header directory of the run (make-includes.sh)
#   manifest                    copy the committed sources manifest to the run's results directory
#   regen-manifest              ... or regenerate it from the sources (scripts/mk_manifest.py)
#   build [cfg,cfg,...]         compile every source under the configurations (default: all 16, +c21-O0h on 6.6)
#   hash                        per-function bytecode hashes of all objects (scripts/hash_objs.py)
#   ref                         load the reference objects unfiltered in the guest, derive the known-good list
#   verify [cfg ...]            load every configuration's objects (known-good programs only) in the guest
#   tables                      analyse: matrix.csv, clusters, rejected list, tables (scripts/rebuild_tables.sh)
# Guests must be up (kernels/vm.sh up g612a, or g66 for the 6.6 run). Outputs: $EVAL_RAW/matrix/<run>/ and $EVAL_OBJS.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RUN=${MATRIX_RUN:-6.12}
export MATRIX_RUN=$RUN
W=$EVAL_RAW/matrix/$RUN
py() { local s=$1; shift; "$EVAL_PYTHON" -I -B "$here/scripts/$s" "$@"; }
committed=$here/results; [ "$RUN" = 6.12 ] || committed=$here/results-$RUN
allcfgs=ref,c21-O0,c21-O1,c21-Os,c21-O3,c21-Oz,c21-v3,c21-v2,c21-v1,c20-O2,c19-O2,c18-O2,c17-O2,gcc-O2,gcc-O1,gcc-Os
[ "$RUN" = 6.6 ] && allcfgs=$allcfgs,c21-O0h
cmdline=${1:-}; shift || true
case $cmdline in
  tools) "$here/build-tools.sh" ;;
  sources) "$here/fetch.sh" ;;
  includes) "$here/make-includes.sh" ;;
  manifest) mkdir -p "$W/results"; cp "$committed/manifest.csv" "$W/results/manifest.csv" ;;
  regen-manifest) py mk_manifest.py ;;
  build) py build.py --configs "${1:-$allcfgs}" --jobs "${JOBS:-6}" ;;
  hash) py hash_objs.py ;;
  ref)
    "$here/scripts/run_guest.sh" ref stock.all "" --no-pass2
    py known_good.py ;;
  verify)
    cfgs=("$@"); [ ${#cfgs[@]} -gt 0 ] || IFS=, read -r -a cfgs <<< "${allcfgs#ref,}"
    "$here/scripts/run_matrix_stock.sh" "${cfgs[@]}" ;;
  tables) "$here/scripts/rebuild_tables.sh" ;;
  *) sed -n '2,14p' "$0"; exit 2 ;;
esac
