#!/usr/bin/env bash
# stage.sh NAME CMDFILE  -> $HINTS_WORK/stage/NAME/ with the loader, the test objects, the hint records and a guest.sh that
# runs every line of CMDFILE as 'hload <line>' (lines starting with '#' are echoed).
# HLOAD (default: $HINTS_WORK/bin/hload) and OBJDIR (default: $HINTS_WORK/progs/out) select another loader / object directory.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
HINTS_WORK="${HINTS_WORK:-$EVAL_WORK/hints}"
d=$HINTS_WORK/stage/$1; rm -rf "$d"; mkdir -p "$d/hints"
cp "${HLOAD:-$HINTS_WORK/bin/hload}" "$d/hload"; cp "${OBJDIR:-$HINTS_WORK/progs/out}"/*.o "$d/"
cp "$EVAL_ROOT"/hints/records/* "$d/hints/" 2>/dev/null || true
cp "$2" "$d/cmds.txt"
cat > "$d/guest.sh" <<'G'
#!/bin/sh
echo 1 > /proc/sys/net/core/bpf_jit_enable 2>/dev/null; echo 0 > /proc/sys/kernel/unprivileged_bpf_disabled 2>/dev/null
while IFS= read -r line; do
  case "$line" in '#'*) echo "$line"; continue;; '') continue;; SEED=*) export HFUZZ_SEED=${line#SEED=}; echo "$line"; continue;; SUB=*) export HFUZZ_SUBSTART=${line#SUB=}; echo "$line"; continue;; NOSUB) unset HFUZZ_SUBSTART; continue;; FORBID=*) export HFUZZ_FORBID_POST=${line#FORBID=}; echo "$line"; continue;; NOFORBID) unset HFUZZ_FORBID_POST; continue;; esac
  echo "CMD $line"
  ./hload $line 2>&1
done < cmds.txt
echo "DMESG-BEGIN"; dmesg | grep -v -E "Spectre V2|ommand line" | grep -E "WARNING|BUG:|Oops|Call Trace|verifier bug|KASAN|general protection|panic" | head -20; echo "DMESG-END"
true
G
chmod +x "$d/guest.sh"
echo "$d"
