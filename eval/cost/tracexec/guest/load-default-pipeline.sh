#!/bin/bash
# guest side: load-default-pipeline.sh "<ENV assignments for the hook>" label...  : default pipeline through the libbpf hook; keeps epass lines + RESULT lines
cd "$HOME/${EVAL_GUEST_DIR:-eval}/cost/tracexec"
YE=$1; shift
for lab in "$@"; do
  echo "### OBJ $lab guest=$(hostname) loader=ytload-epass"
  YENV="LIBBPF_ENABLE_EPASS=1 $YE" bash guest/load-object.sh ytload-epass $lab -v 2>&1 | grep -E "^RESULT|ePass|^epass" 
done
