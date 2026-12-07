#!/usr/bin/env bash
# the named controls of step 4 that are not part of the batch: raw outputs go to results/controls/
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"; cd "$W"; KG="$K/gssh"; mkdir -p results/controls
GA=${G[6.12]}; GB=${G[6.6]}
g() { local who=$1; shift; if [ $who = oracle ]; then $O ssh "cd ~/$GD && sudo ./epass-load $*"; elif [ $who = old612 ]; then "$KG" "$GA" "cd ~/$GD && sudo ./epass-load $*"; else "$KG" "$GB" "cd ~/$GD && sudo ./epass-load $*"; fi; }
{ # readmap: nonnull guard on a lookup that can really return NULL
M=stage_t/bpftests__readmap.v4.o
for w in oracle old612; do echo "### $w raw"; g $w "-p prog --raw $M" | cut -c1-300
  echo "### $w benign clamp(nonnull:6:0)"; g $w "-p prog --apply 'clamp(nonnull:6:0)' $M" | cut -c1-300
  echo "### $w poisoned clamp(nonnull:6:0)"; g $w "-p prog --apply 'clamp(nonnull:6:0)' --poison $M" | cut -c1-300; done; } > results/controls/readmap_nonnull.txt 2>&1
{ # firing demonstration: tightened guard returns throw_ret=7 on ~10% of runs
PK=$(python3 -c "print('00'*64)"); RUNS=$(python3 -c "print(','.join(['$PK']*400))"); P='clamp(size:15:1:39:0;ptr:16:0:36)'; M=stage_c/ref/epbt__mask.bpf.o
for label in exact tighten1; do T=""; [ $label = tighten1 ] && T="--tighten 1"; echo "### old612 $label guard $P $T -g throw_ret=7 (400 runs of one 64-byte packet)"; g old612 "-p prog --apply '$P' $T -g throw_ret=7 --run $RUNS $M" | awk -F'\t' '/^RUN/{c[$3]++} /^APPLY/{print substr($0,1,140)} END{for(k in c) print "retval",k,"x",c[k]}'
  echo "### oracle poisoned $label"; g oracle "-p prog --apply '$P' $T --poison $M" | cut -c1-260; done
echo "### oracle original, 400 runs"; g oracle "-p prog --raw --run $RUNS $M" | awk -F'\t' '/^RUN/{c[$3]++} END{for(k in c) print "retval",k,"x",c[k]}'; } > results/controls/mask_firing.txt 2>&1
{ # the pair maskings1 (guard 1023 vs 1022) and custom loop1
M=stage_t/harness__maskings1_full.v3.o; L=stage_t/custom__loop1.v4.o
for w in oracle old612 old66; do echo "### $w maskings1 raw"; g $w "-p prog --raw $M" | cut -c1-260
 for B in 1023 1022; do for e in "" "--poison"; do echo "### $w maskings1 guard=$B $e"; g $w "-p prog --apply 'clamp(ptr:39:0:$B)' $e $M" | cut -c1-260; done; done; done
for w in oracle old612; do echo "### $w custom loop1 raw"; g $w "-p prog --raw $L" | cut -c1-260
 for e in "" "--poison"; do echo "### $w custom loop1 loop_counter(20833) $e"; g $w "-p prog --apply 'loop_counter(20833)' $e $L" | cut -c1-260; done; done; } > results/controls/t_controls.txt 2>&1
echo done
