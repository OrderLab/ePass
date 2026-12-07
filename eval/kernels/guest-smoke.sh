#!/usr/bin/env bash
# usage: guest-smoke.sh <guest> : full smoke test inside one guest; log in $EVAL_LOGS/smoke-<guest>.txt
# Guests g612*, g66*, g618 are recognised by name. BPF programs are loaded only inside the guest, in ~/$EVAL_GUEST_DIR/kernels.
# Needs smoke/build.sh to have been run, and EVAL_BPFTOOL / EVAL_VERISTAT built. The module step runs only when modtest/Makefile
# has produced evmod.ko for the series.
# EVAL_VLOAD is uploaded and exercised when it exists.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../env.sh"
k=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); g=${1:?usage: guest-smoke.sh <guest>}
case $g in g66*) v=6.6;; g612*) v=6.12;; g618*) v=6.18;; *) echo "unknown guest $g" >&2; exit 2;; esac
sm=$EVAL_KERNELS/smoke; mod=$EVAL_KERNELS/modtest/$v
mkdir -p "$EVAL_LOGS"
out=$EVAL_LOGS/smoke-$g.txt
gd="~/$EVAL_GUEST_DIR/kernels"
{
echo "### smoke $g (kernel series $v) $(date -Is)"
"$k/gssh" "$g" "mkdir -p $gd" || exit 1
files=("$sm/evsmoke" "$sm/smoke.bpf.o" "$sm/ext612.bpf.o" "$sm/trace.bpf.o" "$sm/structops.$v.bpf.o" "$sm/modtest.bpf.o" "$EVAL_BPFTOOL" "$EVAL_VERISTAT")
[ -f "$mod/evmod.ko" ] && files+=("$mod/evmod.ko")
[ -x "$EVAL_VLOAD" ] && files+=("$EVAL_VLOAD")
"$k/gscp" "$g" "${files[@]}" ":$gd/" || exit 1
"$k/gssh" "$g" "cd $gd; V=$v; VLOAD=$(basename "$EVAL_VLOAD"); BPFTOOL=$(basename "$EVAL_BPFTOOL"); VERISTAT=$(basename "$EVAL_VERISTAT")"'
echo "== basics"
echo "uname -r: $(uname -r)"; echo "cmdline: $(cat /proc/cmdline)"
zcat /proc/config.gz | head -n 3 | sed "s/^/config.gz: /"; echo "config.gz lines: $(zcat /proc/config.gz | wc -l)"
zcat /proc/config.gz | grep -E "^CONFIG_(BPF_LSM|DEBUG_INFO_BTF|CGROUP_BPF|SCHED_CLASS_EXT|FUNCTION_TRACER|DYNAMIC_FTRACE_WITH_DIRECT_CALLS|KALLSYMS_ALL|FPROBE|BPF_KPROBE_OVERRIDE|LSM)(=|$)" | sed "s/^/config.gz: /"
ls -la /sys/kernel/btf/vmlinux
mount | grep " /sys/fs/bpf "
echo "lsm: $(cat /sys/kernel/security/lsm)"
sysctl kernel.bpf_stats_enabled kernel.unprivileged_bpf_disabled net.core.bpf_jit_enable 2>&1
sudo sysctl net.core.bpf_jit_harden net.core.bpf_jit_kallsyms 2>&1
echo "taint: $(cat /proc/sys/kernel/tainted)"
echo "== evsmoke core"; sudo ./evsmoke core smoke.bpf.o; echo "exit=$?"
echo "== evsmoke ext (6.12-only features)"; sudo ./evsmoke ext ext612.bpf.o 2>&1 | grep -E "RESULT|program must|unknown|Invalid"
echo "== evsmoke trace (attach-only)"; sudo ./evsmoke trace trace.bpf.o
echo "== struct_ops (tcp_congestion_ops)"; sudo ./$BPFTOOL struct_ops register structops.$V.bpf.o 2>&1 | tail -2; sudo ./$BPFTOOL struct_ops unregister name ev_cc 2>&1 | tail -1
echo "== evsmoke depth"; sudo ./evsmoke depth
if [ -f evmod.ko ]; then echo "== module kfunc"; sudo insmod evmod.ko && sudo ./evsmoke mod modtest.bpf.o; sleep 2; sudo rmmod evmod && echo "rmmod ok"; echo "taint after module: $(cat /proc/sys/kernel/tainted)"
else echo "== module kfunc: skipped (evmod.ko not built; see modtest/Makefile)"; fi
echo "== veristat (libbpf 1.8 static) on smoke.bpf.o"; sudo ./$VERISTAT smoke.bpf.o 2>&1
if [ -x ./$VLOAD ]; then echo "== vload ev_xdp"; sudo ./$VLOAD smoke.bpf.o ev_xdp 2>&1 | head -3; fi
echo "== bpftool"; sudo ./$BPFTOOL version | head -2
' 2>&1
} | tee "$out"
echo "---- summary for $g"; grep -E "core-summary|trace-summary|Registered|depth-max|arena-map-create|taint|modkfunc-test_run" "$out"
