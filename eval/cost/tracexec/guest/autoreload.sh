#!/bin/bash
# guest side: autoreload.sh  -- the 8 programs of two tracexec objects (clang 20 and 21 builds of PR #106) that the kernel accepts without ePass (924,000 to 928,000
# verifier instructions) and rejects with ePass's default-pipeline output (over the limit); each loaded three ways with the hook loader:
#   off   ePass off                                                  on    LIBBPF_ENABLE_EPASS=1
#   auto  LIBBPF_ENABLE_EPASS=1 LIBBPF_ENABLE_AUTORELOAD=1           (libbpf loads the original instructions again when the kernel rejects ePass's output)
# stdout: one "### CASE" line per load followed by the loader's RESULT line and the ePass / retry messages
cd "$HOME/${EVAL_GUEST_DIR:-eval}/cost/tracexec"
for lab in 71dc053_c20_rel 71dc053_c21_rel; do
  for p in sys_execve sys_execveat compat_sys_execve compat_sys_execveat; do
    for mode in off on auto; do
      case $mode in
        off)  e="X=1" ;;
        on)   e="LIBBPF_ENABLE_EPASS=1" ;;
        auto) e="LIBBPF_ENABLE_EPASS=1 LIBBPF_ENABLE_AUTORELOAD=1" ;;
      esac
      echo "### CASE obj=$lab prog=$p mode=$mode env=\"$e\""
      YENV="$e" bash guest/load-object.sh ytload-epass $lab -p $p -v 2>&1 | cut -c1-300 | grep -E "^RESULT|ePass|epass:|Reloading|autoreload|load failed|^### |attach|Error"
    done
  done
done
