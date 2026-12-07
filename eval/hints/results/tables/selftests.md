The 779 selftest BPF programs of the 6.12.120 tree that compile with clang-21 against the 6.12 headers (`harness/build-selftests.sh`; 19 of 798 sources do not compile in this setup: bpf_testmod header clashes) were loaded **without hints**, each program of each object on its own at log level 4, by the same loader, in the same QEMU harness, on the vanilla build (`bzImage-vanilla`) and on the patched kernel (`bzImage-v2`), same `.config`, same source tree except for `hints.patch` (`vm/run-batch2.sh`; raw `results/raw/vm-selftests-vanilla.log`, `results/raw/vm-selftests-v2.log`; summary by `harness/cmp-selftests.py`). 687 of the 779 objects yield at least one program load attempt (the others fail in libbpf before the kernel is involved, identically on both kernels); 3,341 programs in total:

| | programs |
|---|---|
| loaded on both kernels | 3,341 (all of them appear in both runs, none only in one) |
| accepted on both | 1,927 |
| rejected on both | 1,414 (305 of them before the verifier produced statistics: libbpf/BTF/attach failures, same on both) |
| identical verdict, errno, `insn_processed`, total and peak states, message | **3,338** |
| different | **3**: `verifier_lsm.o` `disabled_hook_test1/2/3`, both rejected, and the only difference is the BTF type id printed in the message ("attach_btf_id 77094 points to disabled hook ..." vs "77105"): all three ids differ by exactly +11, i.e. the patched kernel's BTF has 11 more types before them (the new structs, enums and pointer types of the patch; inferred from the shift, the BTF dumps were not diffed), which shifts later ids |

These are loads, not run-time tests of the selftests' expected values (the selftest runner was not built). On the earlier 7.2.8 prototype run (same method): 1,905 programs, 1,904 identical.
