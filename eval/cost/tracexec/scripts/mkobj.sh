#!/usr/bin/env bash
# usage: mkobj.sh <commit> <clang-major> <outdir> [rel|debug] [mcpu]
# Compiles the tracexec BPF program the way its build.rs + libbpf-cargo 0.24.8 do (flags read from their source; the build script itself is NOT run):
#   clang -I include -D TRACEXEC_TARGET_X86_64 -D MAX_CPUS=64 [-DEBPF_DEBUG] -I <libbpf headers> -fno-stack-protector -D__TARGET_ARCH_x86 -g -O2 -target bpf -c tracexec_system.bpf.c
# then libbpf's linker pass (bpftool gen object = what libbpf_rs::Linker does), which drops DWARF and keeps BTF.
# Inputs (fetched by ../fetch.sh): the tracexec checkout $EVAL_THIRD_PARTY/tracexec, libbpf headers $EVAL_DOWNLOADS/tracexec/libbpf-1.5.0 (libbpf-1.4.5 for
# commit de253446; set HDR to override). Output: <outdir>/tracexec_system.bpf.o (put objects under $EVAL_OBJS/tracexec/<commit>_c<clang>_<rel|debug>/).
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../../../env.sh"
commit=$1; cv=$2; out=$3; dbg=${4:-rel}; mcpu=${5:-}
repo="$EVAL_THIRD_PARTY/tracexec"
case $cv in 17) CL=$EVAL_CLANG17 ;; 18) CL=$EVAL_CLANG18 ;; 19) CL=$EVAL_CLANG19 ;; 20) CL=$EVAL_CLANG20 ;; 21) CL=$EVAL_CLANG ;; *) echo "unsupported clang major $cv" >&2; exit 2 ;; esac
HDR=${HDR:-$EVAL_DOWNLOADS/tracexec/libbpf-1.5.0}
src="$EVAL_WORK/tracexec-src/$commit"
if [ ! -d "$src" ]; then
  mkdir -p "$src"
  if git -C "$repo" cat-file -e "$commit:src/bpf/tracexec_system.bpf.c" 2>/dev/null; then
    git -C "$repo" archive "$commit" src/bpf include | tar -x -C "$src"
  else
    git -C "$repo" archive "$commit" crates/tracexec-backend-ebpf/src crates/tracexec-backend-ebpf/include | tar -x -C "$src"
  fi
fi
if [ -f "$src/src/bpf/tracexec_system.bpf.c" ]; then c=$src/src/bpf/tracexec_system.bpf.c; inc=$src/include; else c=$src/crates/tracexec-backend-ebpf/src/tracexec_system.bpf.c; inc=$src/crates/tracexec-backend-ebpf/include; fi
mkdir -p "$out"
flags=(-I "$inc" -D TRACEXEC_TARGET_X86_64 -D MAX_CPUS=64)
[ "$dbg" = debug ] && flags+=(-DEBPF_DEBUG)
[ -n "$mcpu" ] && mcpu_flag=(-mcpu=$mcpu) || mcpu_flag=()
raw=$out/raw.o
"$CL" "${flags[@]}" -I "$HDR" -fno-stack-protector -D__TARGET_ARCH_x86 -g -O2 -target bpf "${mcpu_flag[@]}" -c "$c" -o "$raw"
"$EVAL_BPFTOOL" gen object "$out/tracexec_system.bpf.o" "$raw"
echo "$out/tracexec_system.bpf.o"
