#!/usr/bin/env bash
# Certificate pipeline over the programs of the version-induced corpus on both old kernels (6.12.120 and 6.6.163).
# Runs in $W (see common.sh); $EPASS_LOAD is copied there as epass-load.
#   pipeline.sh all      : ship tool, run loop (step 3), oracle logs + ranges + loop with ranges (step 5), certificates (step 4), bytes (step 4b)
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"; cd "$W"
INP=$(cat results/inputs.txt)
ship() { for v in 6.12 6.6; do "$K/gssh" ${G[$v]} "mkdir -p ~/$GD"; "$K/gscp" ${G[$v]} epass-load "$P/guest/rep.py" "$P/guest/rep2.py" "$P/guest/cert.py" "$P/guest/collect.py" results/inputs.txt :~/$GD/; done
         $O ssh "mkdir -p ~/$GD"
         $O scp epass-load "$P/guest/olog.py" "$P/guest/cert.py" results/inputs.txt :~/$GD/; }
step3() { for v in 6.12 6.6; do "$K/gscp" ${G[$v]} results/vlist_$v.tsv :~/$GD/vlist.tsv
            ( "$K/gssh" ${G[$v]} "cd ~/$GD && sudo python3 rep.py vlist.tsv rep_$v.jsonl --run $INP" > logs/rep_$v.out 2>&1 ) & done; wait
          mkdir -p results/raw/rep; for v in 6.12 6.6; do "$K/gscp" ${G[$v]} :~/$GD/rep_$v.jsonl results/raw/rep/; done; }
step5() { python3 -I - <<'PY'
import sys
sys.path.insert(0, __import__('os').environ['P'] + '/scripts')
from parse_rep import load
for ver in ('6.12','6.6'):
    R=load(f'results/raw/rep/rep_{ver}.jsonl'); n=0
    with open(f'results/s5list_{ver}.tsv','w') as o:
        for (path,prog),r in R.items():
            if not r['loaded']:
                o.write(f'{path}\t{prog}\t{n}\n'); n+=1
    print(ver,n,'unrepaired')
PY
  for v in 6.12 6.6; do $O scp results/s5list_$v.tsv :~/$GD/; done
  $O ssh "cd ~/$GD && sudo rm -rf ol612 ol66 && sudo python3 olog.py s5list_6.12.tsv ol612 && sudo python3 olog.py s5list_6.6.tsv ol66 && sudo chown -R ubuntu ol612 ol66"
  rm -rf results/raw/olog; mkdir -p results/raw/olog; $O scp -r :~/$GD/ol612 :~/$GD/ol66 results/raw/olog/
  for p in "ol612 6.12" "ol66 6.6"; do set -- $p; rm -rf results/ranges_$2; mkdir -p results/ranges_$2; for f in results/raw/olog/$1/*.log; do b=$(basename $f .log); python3 -I "$P/scripts/oracle_ranges.py" $f results/ranges_$2/$b.txt > /dev/null; done; done
  for v in 6.12 6.6; do "$K/gssh" ${G[$v]} "rm -rf ~/$GD/ranges; mkdir -p ~/$GD/ranges"; "$K/gscp" ${G[$v]} results/ranges_$v/*.txt :~/$GD/ranges/; "$K/gscp" ${G[$v]} results/s5list_$v.tsv :~/$GD/s5list.tsv
            ( "$K/gssh" ${G[$v]} "cd ~/$GD && sudo python3 rep2.py s5list.tsv rep2_$v.jsonl" > logs/rep2_$v.out 2>&1 ) & done; wait
  mkdir -p results/raw/rep2; for v in 6.12 6.6; do "$K/gscp" ${G[$v]} :~/$GD/rep2_$v.jsonl results/raw/rep2/; done; }
step4() { python3 -I "$P/scripts/mk_certlist.py"   # every loaded repair of the loop runs (set CERTIFY_LOOP_RUN / CERTIFY_LOOP_RUN66 to include them)
  for v in 6.12 6.6; do $O scp results/certlist_$v.tsv :~/$GD/; "$K/gscp" ${G[$v]} results/certlist_$v.tsv :~/$GD/certlist.tsv
            ( "$K/gssh" ${G[$v]} "cd ~/$GD && sudo python3 cert.py old certlist.tsv cert_old_$v.jsonl" > logs/cert_old_$v.out 2>&1 ) & done
  $O ssh "cd ~/$GD && sudo python3 cert.py oracle certlist_6.12.tsv cert_or_6.12.jsonl && sudo python3 cert.py oracle certlist_6.6.tsv cert_or_6.6.jsonl"; wait
  mkdir -p results/raw/cert; for v in 6.12 6.6; do "$K/gscp" ${G[$v]} :~/$GD/cert_old_$v.jsonl results/raw/cert/; done; $O scp :~/$GD/cert_or_6.12.jsonl :~/$GD/cert_or_6.6.jsonl results/raw/cert/; }
# bytes of the benign and the poisoned program on the analyser and on the old-kernel guests (read by cert_report.py)
step4b() { mkdir -p results/raw/bp
  for v in 6.12 6.6; do ( "$K/gssh" ${G[$v]} "cd ~/$GD && sudo python3 binpair2.py certlist.tsv bp_old_$v.jsonl epass-load" > logs/bp_old_$v.out 2>&1 ) & done
  $O ssh "cd ~/$GD && sudo python3 binpair2.py certlist_6.12.tsv bp_or_6.12.jsonl epass-load && sudo python3 binpair2.py certlist_6.6.tsv bp_or_6.6.jsonl epass-load" > logs/bp_oracle.out 2>&1; wait
  for v in 6.12 6.6; do "$K/gscp" ${G[$v]} :~/$GD/bp_old_$v.jsonl results/raw/bp/; done; $O scp :~/$GD/bp_or_6.12.jsonl :~/$GD/bp_or_6.6.jsonl results/raw/bp/; }
case ${1:-all} in
  ship) ship;; step3) ship; step3;; step5) step5;; step4) step4;; step4b) step4b;;
  all) ship; step3; step5; step4; step4b;;
esac
