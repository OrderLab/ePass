#!/usr/bin/env bash
# usage: make-sets.sh : build the two object directories that are not simply a matrix tree,
#   $EVAL_COST_SETS/cx        the objects of the compiler matrix's complexity rows (../../search/sets/cx.tsv) plus three named
#                             clang-21 -O1 objects, named <configuration>__<object>
#   $EVAL_COST_SETS/tracexec  the 30 tracexec objects, named <commit>_c<clang>_<rel|debug>.bpf.o (from $EVAL_OBJS/tracexec/, see ../../tracexec/)
#   $EVAL_COST_SETS/ref       the reference objects of the compiler matrix that the search sets use (symlink to $EVAL_OBJS/ref)
# The compiler-matrix objects must exist: $EVAL_OBJS/<configuration>/<object> (see corpus/).
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../../../env.sh"
SETS="${EVAL_COST_SETS:-$EVAL_OBJS/cost-sets}"
mkdir -p "$SETS/cx" "$SETS/tracexec"
ln -sfn "$EVAL_OBJS/ref" "$SETS/ref"
cut -f3 "$here/../../search/sets/cx.tsv" | sort -u | while IFS=/ read -r _ cfg obj; do
  cp -n "$EVAL_OBJS/$cfg/$obj" "$SETS/cx/${cfg}__${obj}"
done
for o in st__test_cls_redirect.bpf.o st__strobemeta.bpf.o xdptools__xdp-trafficgen_xdp_trafficgen.bpf.o; do
  cp -n "$EVAL_OBJS/c21-O1/$o" "$SETS/cx/c21-O1__$o"
done
for d in "$EVAL_OBJS"/tracexec/*/; do
  lab=$(basename "$d"); cp -n "$d/tracexec_system.bpf.o" "$SETS/tracexec/$lab.bpf.o"
done
echo "cx: $(ls "$SETS/cx" | wc -l) objects, tracexec: $(ls "$SETS/tracexec" | wc -l) objects"
