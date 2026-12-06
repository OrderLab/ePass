#!/usr/bin/env bash
# Runs INSIDE a guest, from ~/g (corpus/, gload-stock, gload-epass uploaded by run-kernel.sh).
# usage: [BASE_POPT=<passes>] guest-run-base.sh <native-isa-level 3|4> [quick]
# Produces out/<tag>.csv and out/logs/<tag>/*.log for every (loader, build configuration, ePass target).
# BASE_POPT is appended to the pass list of every ePass row: with the current tool use BASE_POPT='!sdiv_lower,!xadd_dead' to get the
# behaviour before the two lowerings existed (the "subprograms + repair passes" column of the tables).
cd ~/g || exit 1
L=${1:-3}
BP=${BASE_POPT:-}
mkdir -p out/logs
uname -a > out/uname.txt
cat /etc/os-release > out/os-release.txt
ls /sys/kernel/btf/vmlinux >> out/uname.txt 2>&1
export GLOAD_NOTHING=1
run() { # tag bin cfg [ENV=VAL...]
    local tag=$1 bin=$2 cfg=$3; shift 3
    rm -f out/$tag.csv; rm -rf out/logs/$tag
    echo "=== $tag $(date +%T)" | tee -a out/run.log
    sudo env "$@" nice ./$bin -t $tag -o out/$tag.csv -d out/logs/$tag corpus/$cfg/*/*.bpf.o > out/$tag.stderr 2>&1
    echo "    done rc=$? rows=$(wc -l < out/$tag.csv)" | tee -a out/run.log
}
E="LIBBPF_ENABLE_EPASS=1"
BPO=(); [ -n "$BP" ] && BPO=("LIBBPF_EPASS_POPT=$BP")
for c in v4 v3 v2 v1; do run stock-$c gload-stock $c X=1; done
# ePass rows: target level isaN = the instruction-set level ePass lowers to
run epass-v4-isa3 gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v3 "${BPO[@]}"
run epass-v4-isa2 gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v2 "${BPO[@]}"
run epass-v4-isa4 gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v4 "${BPO[@]}"
run epass-v3-isa3 gload-epass v3 $E LIBBPF_EPASS_GOPT=isa=v3 "${BPO[@]}"
run epass-v2-isa2 gload-epass v2 $E LIBBPF_EPASS_GOPT=isa=v2 "${BPO[@]}"
if [ "${2:-}" != quick ]; then
# ablations on the native-ISA row
run epass-v4-isa$L-nosub gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v$L,nosubprog "${BPO[@]}"
ALL=stack_promote,zext_args,frame_align,ptr_bool,edge_eq,ext_cse,ctx_cse,undef_init,zext_elim
NOP=; for p in ${ALL//,/ }; do NOP="$NOP,!$p"; done; NOP=${NOP#,}
run epass-v4-isa$L-nopasses gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v$L "LIBBPF_EPASS_POPT=${BP:+$BP,}$NOP"
# per-pass ablation rows are skipped on the 6.12 reference kernel (nothing to attribute there)
case "$(uname -r)" in 6.12*) ;; *)
for p in ${ALL//,/ }; do
    run epass-v4-isa$L-no_$p gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v$L "LIBBPF_EPASS_POPT=${BP:+$BP,}!$p"
done;; esac
fi
echo ALLDONE >> out/run.log
