#!/usr/bin/env bash
# Runs INSIDE a vanilla-kernel guest (the 6.6.163 guest from kernels/), from ~/$EVAL_GUEST_DIR/portability/g.
cd "$HOME/${EVAL_GUEST_DIR:-eval}/portability/g" || exit 1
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
for c in v4 v3 v2 v1; do run stock-$c gload-stock $c X=1; done
run epass-v4-isa4 gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v4
run epass-v4-isa4-no_both gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v4 "LIBBPF_EPASS_POPT=!sdiv_lower,!xadd_dead"
run epass-v4-isa4-nosub gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v4,nosubprog
run epass-v4-isa3 gload-epass v4 $E LIBBPF_EPASS_GOPT=isa=v3
echo ALLDONE >> out/run.log
