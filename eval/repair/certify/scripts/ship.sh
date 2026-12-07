#!/usr/bin/env bash
# ship the repair driver, the guest scripts, the inputs and the objects to the two old-kernel guests and to the analyser guest
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"; cd "$W"
tar -czf "$W/objs.tgz" stage_c stage_t stage_h stage_p 2>/dev/null || tar -czf "$W/objs.tgz" $(ls -d stage_* )
cp "$EPASS_LOAD" "$W/epass-load"
# objects of the loop jobs (compiler matrix, BPFix, original programs) named in results/certobjs.tsv by mk_certlist.py
if [ -s results/certobjs.tsv ]; then rm -rf "$W/loopobjs"; while IFS=$'\t' read -r h r; do mkdir -p "$W/loopobjs/$(dirname "$r")"; cp "$h" "$W/loopobjs/$r"; done < results/certobjs.tsv
    tar -czf "$W/objs_loop.tgz" -C "$W/loopobjs" .; else tar -czf "$W/objs_loop.tgz" -T /dev/null; fi
for v in 6.12 6.6; do g=${G[$v]}; "$K/gssh" $g "mkdir -p ~/$GD"
  "$K/gscp" $g "$W/epass-load" "$P/guest/rep.py" "$P/guest/rep2.py" "$P/guest/cert.py" "$P/guest/collect.py" "$P/guest/olog.py" "$P/guest/binpair2.py" "$W/results/inputs.txt" "$W/objs.tgz" "$W/objs_loop.tgz" :~/$GD/
  "$K/gssh" $g "cd ~/$GD && tar xzf objs.tgz && tar xzf objs_loop.tgz && chmod +x epass-load"; done
$O ssh "mkdir -p ~/$GD"
$O scp "$W/epass-load" "$P/guest/olog.py" "$P/guest/cert.py" "$P/guest/binpair2.py" "$W/results/inputs.txt" "$W/objs.tgz" "$W/objs_loop.tgz" :~/$GD/
$O ssh "cd ~/$GD && tar xzf objs.tgz && tar xzf objs_loop.tgz && chmod +x epass-load"
echo shipped
