#!/usr/bin/env bash
# step 7: the original evaluation programs that 7.2.8 accepts and the old kernel rejects: loop, then certificates
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"; cd "$W"; INP=$(cat results/inputs.txt); mkdir -p results/raw/t
for v in 6.12 6.6; do "$K/gssh" ${G[$v]} "mkdir -p ~/$GD"; "$K/gscp" ${G[$v]} epass-load "$P/guest/rep.py" "$P/guest/cert.py" results/inputs.txt results/tlist_$v.tsv :~/$GD/; "$K/gscp" ${G[$v]} results/tlist_$v.tsv :~/$GD/tlist.tsv
  "$K/gssh" ${G[$v]} "cd ~/$GD && sudo python3 rep.py tlist.tsv trep_$v.jsonl --run $INP" > /dev/null
  "$K/gscp" ${G[$v]} :~/$GD/trep_$v.jsonl results/raw/t/; done
python3 -I - <<'PY'
import json,sys
sys.path.insert(0, __import__('os').environ['P'] + '/scripts')
from parse_rep import parse
for ver in ('6.12','6.6'):
    with open(f'results/tcert_{ver}.tsv','w') as o:
        for l in open(f'results/raw/t/trep_{ver}.jsonl'):
            d=json.loads(l); r=parse(d)
            if r['loaded'] and r['rung']!='original':
                o.write(f"{d['path']}\t{d['prog']}\t{r['tsv']['popt']}\t\n")
PY
$O scp epass-load "$P/guest/cert.py" results/inputs.txt results/tcert_6.12.tsv results/tcert_6.6.tsv :~/$GD/
for v in 6.12 6.6; do "$K/gscp" ${G[$v]} results/tcert_$v.tsv :~/$GD/; ( "$K/gssh" ${G[$v]} "cd ~/$GD && sudo python3 cert.py old tcert_$v.tsv tcert_old_$v.jsonl" > /dev/null ) & done
$O ssh "cd ~/$GD && sudo python3 cert.py oracle tcert_6.12.tsv tcert_or_6.12.jsonl && sudo python3 cert.py oracle tcert_6.6.tsv tcert_or_6.6.jsonl" > /dev/null; wait
for v in 6.12 6.6; do "$K/gscp" ${G[$v]} :~/$GD/tcert_old_$v.jsonl results/raw/t/; done; $O scp :~/$GD/tcert_or_6.12.jsonl :~/$GD/tcert_or_6.6.jsonl results/raw/t/
