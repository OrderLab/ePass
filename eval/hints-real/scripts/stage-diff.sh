#!/usr/bin/env bash
# stage-diff.sh RUN...: $HINTS_REAL_WORK/stage-diff/ for vm/guest-diff.sh: the objects with the section of the pipeline
# runs RUN and their programs. Run it with SMP=1: per-CPU maps of programs tested on two CPUs differ from run to run.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
w=$HINTS_REAL_WORK st=$w/stage-diff
rm -rf "$st"; mkdir -p "$st/o"; : > "$st/jobs.txt"
for r in "$@"; do
    while IFS='|' read -r key obj progs; do
        cp "$w/raw/$r/out/objs/$key.o" "$st/o/$key.o"
        for ip in $progs; do echo "$key|${ip%%:*}|${ip#*:}" >> "$st/jobs.txt"; done
    done < "$w/stage-$r/jobs.txt"
done
cp "$EPASS_TUNE" "$st/epass-tune"; echo epass-tune > "$st/dynbins"
cp "$(dirname "${BASH_SOURCE[0]}")/../vm/guest-diff.sh" "$st/"
printf '#!/bin/sh\nsh ./guest-diff.sh\n' > "$st/guest.sh"
