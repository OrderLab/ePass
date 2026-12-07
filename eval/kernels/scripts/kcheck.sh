#!/usr/bin/env bash
# usage: kcheck.sh <series> : report fragment =y requests that did not survive olddefconfig, plus the required list
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ver=$1; cfg=$EVAL_KBUILD/$ver/.config
[ -f "$cfg" ] || { echo "kcheck.sh: $cfg missing" >&2; exit 1; }
echo "== fragment =y requests not =y in $cfg"
grep -E '^CONFIG_[A-Z0-9_]+=y$' "$here/config/eval.fragment" | while IFS='=' read -r k v; do
  got=$(grep -E "^$k=" "$cfg" || true)
  if [ -z "$got" ]; then if grep -q "^# $k is not set" "$cfg"; then echo "NOT SET (dep unmet?): $k"; else echo "ABSENT (symbol does not exist in this version, or is hidden by an unmet dependency): $k"; fi
  elif [ "$got" != "$k=y" ]; then echo "DIFFERENT: $got"; fi
done
echo "== required list"
for s in BPF_SYSCALL BPF_JIT DEBUG_INFO_BTF IKCONFIG IKCONFIG_PROC CGROUP_BPF BPF_LSM BPF_EVENTS KPROBES UPROBES FPROBE FUNCTION_TRACER FTRACE_SYSCALLS DYNAMIC_FTRACE_WITH_DIRECT_CALLS BPF_KPROBE_OVERRIDE FUNCTION_ERROR_INJECTION NET_CLS_BPF NET_ACT_BPF NET_SCH_INGRESS XDP_SOCKETS BPF_STREAM_PARSER LWTUNNEL_BPF NETFILTER_BPF_LINK SCHED_CLASS_EXT MODULES MODULE_UNLOAD KALLSYMS_ALL PERF_EVENTS; do
  got=$(grep -E "^CONFIG_$s=" "$cfg" || true); [ -z "$got" ] && { grep -q "^# CONFIG_$s is not set" "$cfg" && got="CONFIG_$s not set" || got="CONFIG_$s ABSENT"; }; echo "$got"
done
grep -E '^CONFIG_LSM=|^CONFIG_RUST=|CONFIG_BPF_EPASS|^CONFIG_CC_VERSION_TEXT|^CONFIG_LOCALVERSION=' "$cfg"
echo "modules (=m): $(grep -c '=m$' "$cfg")"
