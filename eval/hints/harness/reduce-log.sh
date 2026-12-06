#!/usr/bin/env bash
# reduce-log.sh IN.log > OUT.log : keep only the lines the table scripts read from a raw VM log (vm/run-vm.sh output):
# test commands, RESULT / TESTRUN / FUZZ / VIOLATION lines, comments, the dmesg check block, the kernel version and the pass/fail footer.
# The boot banner and kernel boot messages are dropped. Used to make the committed copies in results/raw/.
set -euo pipefail
LC_ALL=C tr -d '\r' < "$1" | LC_ALL=C awk '
  /^(RESULT|CMD |# |VIOLATION|FUZZ|SUB=|SEED=|NOSUB|FORBID|NOFORBID|TESTRUN|EXT |TCSETUP|open |HINTS_VM_|qemu exit)/ { print; next }
  /DMESG-BEGIN/ { d = 1; print; next }
  /DMESG-END/   { d = 0; print; next }
  d             { print; next }
  /HINTS-VM: kernel/ { sub(/^.*HINTS-VM: kernel/, "HINTS-VM: kernel"); print }
'
