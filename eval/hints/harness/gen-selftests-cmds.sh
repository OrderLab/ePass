#!/usr/bin/env bash
# Write the command list for the no-hint selftest regression run: one 'hload -l 4 OBJ' per compiled selftest object, in name order.
#   gen-selftests-cmds.sh [OBJDIR] > "$HINTS_WORK/gen/cmds/cmds-selftests.txt"      (OBJDIR default: $HINTS_WORK/selftests/out)
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
HINTS_WORK="${HINTS_WORK:-$EVAL_WORK/hints}"
d=${1:-$HINTS_WORK/selftests/out}
for o in $(cd "$d" && LC_ALL=C ls ./*.o | sed 's#^\./##'); do
  echo "# OBJ $o"
  echo "-l 4 $o"
done
