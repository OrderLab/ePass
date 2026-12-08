#!/usr/bin/env bash
# stage-earlier.sh SETFILE: $HINTS_REAL_WORK/stage-earlier/ for vm/guest-exp.sh: for every object of SETFILE that has a
# record file in records/earlier/ (the earlier measurement's best sets, re-keyed to function and offset by
# scripts/earlier2text.py), the original object and a copy with those records in its section (epass-tune --set-hints).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
w=$HINTS_REAL_WORK st=$w/stage-earlier
rm -rf "$st"; mkdir -p "$st/o" "$st/x"; : > "$st/jobs.txt"
tail -n +2 "$1" | while IFS=$'\t' read -r set id obj prog; do
    key=${obj//\//__}; key=${key%.bpf.o}; key=${key%.o}
    rec=$here/records/earlier/$key.txt
    [[ -f $rec ]] && grep -q "^$prog	" "$rec" || continue
    case $obj in tx/*) src=$EVAL_OBJS/tracexec/${obj#tx/};; *) src=$EVAL_COST_OBJS/$obj;; esac
    [[ -f $st/o/$key.o ]] || { cp "$src" "$st/o/$key.o"; "$EPASS_TUNE" --set-hints "$rec" --write-hints "$st/x/$key.o" "$src" > /dev/null; }
    echo "$key|${set}__$id|$prog" >> "$st/jobs.txt"
done
cp "$w/bin/hpload" "$w/bin/hpload-stock" "$here/vm/guest-exp.sh" "$st/"
printf '#!/bin/sh\nsh ./guest-exp.sh\n' > "$st/guest.sh"
wc -l < "$st/jobs.txt"
