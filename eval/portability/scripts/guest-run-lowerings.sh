#!/usr/bin/env bash
# Runs INSIDE a guest, from ~/g. The rows that show what the two lowerings (xadd_dead, sdiv_lower) add.
# usage: guest-run-lowerings.sh <native-isa-level 3|4>
cd ~/g || exit 1
L=${1:-3}
mkdir -p out/logs
uname -a > out/uname.txt
export GLOAD_NOTHING=1
run() { # tag bin cfg [ENV=VAL...]
    local tag=$1 bin=$2 cfg=$3; shift 3
    rm -f out/$tag.csv; rm -rf out/logs/$tag
    echo "=== $tag $(date +%T)" | tee -a out/run.log
    sudo env "$@" nice ./$bin -t $tag -o out/$tag.csv -d out/logs/$tag corpus/$cfg/*/*.bpf.o > out/$tag.stderr 2>&1
    echo "    done rc=$? rows=$(wc -l < out/$tag.csv)" | tee -a out/run.log
}
E="LIBBPF_ENABLE_EPASS=1"
run stock-v4 gload-stock v4 X=1
# both lowerings on (the default pipeline)
run epass-v4-isa3 gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v3
run epass-v4-isa2 gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v2
run epass-v4-isa4 gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v4
run epass-v3-isa3 gload-epass v3 $E LIBBPF_EPASS_GOPT=isa=v3
run epass-v2-isa2 gload-epass v2 $E LIBBPF_EPASS_GOPT=isa=v2
# each lowering alone, and neither (= the behaviour before the lowerings)
run epass-v4-isa$L-no_xadd_dead gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v$L "LIBBPF_EPASS_POPT=!xadd_dead"
run epass-v4-isa$L-no_sdiv_lower gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v$L "LIBBPF_EPASS_POPT=!sdiv_lower"
run epass-v4-isa$L-no_both gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v$L "LIBBPF_EPASS_POPT=!sdiv_lower,!xadd_dead"
echo ALLDONE >> out/run.log
