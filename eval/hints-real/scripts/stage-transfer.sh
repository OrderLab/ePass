#!/usr/bin/env bash
# stage-transfer.sh RUN...: $HINTS_REAL_WORK/stage-transfer/ for vm/guest-transfer.sh: the section of every tracexec
# object of the pipeline runs RUN (text form, src/LABEL.txt) and all tracexec builds ($EVAL_OBJS/tracexec/LABEL/).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
w=$HINTS_REAL_WORK st=$w/stage-transfer
rm -rf "$st"; mkdir -p "$st/src" "$st/t"
for r in "$@"; do
    for f in "$w/raw/$r/out/objs/"tx__*.o; do
        [[ -e $f ]] || continue
        k=$(basename "$f" .o); k=${k#tx__}; k=${k%__tracexec_system}
        "$EPASS_TUNE" --show-hints "$f" | grep '^HINT' | cut -f2- > "$st/src/$k.txt"
    done
done
for d in "$EVAL_OBJS"/tracexec/*/; do cp "$d/tracexec_system.bpf.o" "$st/t/$(basename "$d").o"; done
cp "$EPASS_TUNE" "$st/epass-tune"
cp "$w/bin/hpload" "$w/bin/hpload-stock" "$(dirname "${BASH_SOURCE[0]}")/../vm/guest-transfer.sh" "$st/"
echo epass-tune > "$st/dynbins"
printf '#!/bin/sh\nsh ./guest-transfer.sh\n' > "$st/guest.sh"
