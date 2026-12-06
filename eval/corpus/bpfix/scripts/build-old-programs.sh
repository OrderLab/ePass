#!/usr/bin/env bash
# build-old-programs.sh [modern|old|prebuilt|all] : build the original evaluation programs.
# The sources are read in place from this repository (old-programs.tsv maps <set>/<name> to a path under $EPASS_REPO); nothing is
# copied. Objects go to $EVAL_OBJS/old-programs/ as <set>__<name>.<cpu>.o and a build log build.tsv.
#   modern    clang-21 -O2 -g -target bpf at -mcpu=v3 and v4                       -> obj/<set>__<name>.v{3,4}.o
#   old       the recipe of the repository's test/Makefile: clang-17 -O2, default cpu -> obj_old/<set>__<name>.c17v1.o
#             (sets bpftests, custom, evaluation, progs, rejected, evaluation_msan, evaluation_speed, progs_tengjiang)
#   prebuilt  the kernel-sample and bpftrace objects that the repository ships (test/progs/{kernel_samples,bpftrace}) -> prebuilt/
# Headers: vmlinux.h of the 7.2.8 kernel ($EVAL_RAW/matrix/7.2/include, made by `MATRIX_RUN=7.2 corpus/matrix/make-includes.sh`),
# the system libbpf headers (libbpf-dev) and the repository's test/progs directory. Programs that need user-space headers or newer
# vmlinux.h types fail to build and are logged as BUILDFAIL (in the original runs: bpftests/tailcall_us, progs_thejokr/probe, progs_libbpf/fentry and kprobe).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
HERE="$EVAL_ROOT/corpus/bpfix"
INC="$EVAL_RAW/matrix/7.2/include"
OUT="$EVAL_OBJS/old-programs"
what=${1:-all}
[ -r "$INC/vmlinux.h" ] || { echo "build-old-programs.sh: $INC/vmlinux.h missing (run corpus/matrix/make-includes.sh with MATRIX_RUN=7.2)" >&2; exit 1; }
CL21=$EVAL_CLANG; CL17=$EVAL_CLANG17
FLAGS=(-O2 -g -target bpf -D__TARGET_ARCH_x86 -I"$INC" -I/usr/include/x86_64-linux-gnu -I"$EPASS_REPO/test/progs" -Wno-everything)
mkdir -p "$OUT/obj" "$OUT/obj_old" "$OUT/prebuilt"
: > "$OUT/build.tsv"

build_one() { # clang out-file set name src extra-cpu-flag
  local cl=$1 out=$2 set=$3 name=$4 src=$5 cpu=$6
  if "$cl" "${FLAGS[@]}" ${cpu:+-mcpu=$cpu} -I"$(dirname "$src")" -c "$src" -o "$out" 2> "$out.err"; then
    printf '%s\t%s\t%s\tOK\n' "$set" "$name" "${cpu:-v1}" >> "$OUT/build.tsv"; rm -f "$out.err"
  else
    printf '%s\t%s\t%s\tBUILDFAIL\t%s\n' "$set" "$name" "${cpu:-v1}" "$(grep -m1 error: "$out.err" | tr '\t' ' ')" >> "$OUT/build.tsv"
    rm -f "$out"
  fi
}

if [ "$what" = modern ] || [ "$what" = all ]; then
  tail -n +2 "$HERE/old-programs.tsv" | while IFS=$'\t' read -r set name path; do
    for cpu in v3 v4; do build_one "$CL21" "$OUT/obj/${set}__${name}.${cpu}.o" "$set" "$name" "$EPASS_REPO/$path" "$cpu"; done
  done
fi
if [ "$what" = old ] || [ "$what" = all ]; then
  tail -n +2 "$HERE/old-programs.tsv" | while IFS=$'\t' read -r set name path; do
    case $set in bpftests|custom|evaluation|progs|rejected|evaluation_msan|evaluation_speed|progs_tengjiang) ;; *) continue ;; esac
    build_one "$CL17" "$OUT/obj_old/${set}__${name}.c17v1.o" "$set" "$name" "$EPASS_REPO/$path" ""
  done
fi
if [ "$what" = prebuilt ] || [ "$what" = all ]; then
  for f in "$EPASS_REPO"/test/progs/bpftrace/*.o; do cp -f "$f" "$OUT/prebuilt/bpftrace__$(basename "$f")"; done
  for f in "$EPASS_REPO"/test/progs/kernel_samples/*.o; do cp -f "$f" "$OUT/prebuilt/$(basename "$f")"; done
fi
echo "built: $(grep -c OK "$OUT/build.tsv") ok, $(grep -c BUILDFAIL "$OUT/build.tsv" || true) failed (see $OUT/build.tsv)"
