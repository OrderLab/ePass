# Soundness tests of the hint patch (Linux 6.12.120, patched kernel "v2")

Every test boots a kernel in a disposable QEMU (`vm/run-vm.sh`), loads programs with `harness/hload` and compares the verdict with the
expected one. Raw logs (reduced): `raw/vm-*.log`. Test lists: `../vm/cmds/`.

| Test | Result | Source |
|---|---|---|
| Negative tests: 79 hinted loads that must be rejected, ignored or leave the verdict unchanged (unsafe programs, too-wide and too-narrow ranges, pointers, stack slots, loops, subprograms, unprivileged loader, malformed attributes) | 79 of 79 give the 7.2.8 prototype's verdict and error; only the applied/ignored counters of the two `n_loop_2000` rows differ by one (one extra loop iteration on 6.12) | `tables/neg-v2.md` |
| Contract tests (CONTRACT_PRE / CONTRACT_POST on global functions) | 25 of 25 identical to the 7.2.8 prototype | `tables/s1-v2.md` |
| Cases found while auditing the contract code: precondition re-assumed at a loop header, tail call below a function with a postcondition, `freplace` of such a function, contracts on the exception callback and on a callback | accepted by the earlier contract code (kernel holes-v1), rejected or refused by v2 | `tables/holes.md` |
| Mutation tests: five kernels with one deliberate unsound edit (m1 precision stops at the hint, m2 no precision mark on a checked argument, m3 a generalisation counts as a write for liveness (6.12 specific), m4 no containment check, v1 no read mark in the contract check) | each mutation is accepted by at least one unsafe test program; v2 rejects every unsafe row | `tables/mutation-matrix.md` |
| Fuzz, v2, random hint sets on every test program | 199,800 core loads, 93,000 contract loads, 48,000 adversarial contract loads: 0 unsafe accepts, dmesg clean | `raw/vm-fuzz-v2.log`, `vm-s1f-v2.log`, `vm-s1hf-v2.log` |
| Fuzz, v2, with a checkpoint at every prune point (`--state-freq`) | 199,800 + 93,000 + 48,000 + 42,000 loads: 0 unsafe accepts | `tables/fuzz-sensitivity.md` |
| Fuzz sensitivity (does the fuzzer find known bugs?) | m4: 461 violations; earlier contract code (holes-v1): 76; v1 without `--state-freq`: **0 of 93,000** (missed), with `--state-freq`: 16 of 42,000; m3: 4; m1: 496 | `tables/fuzz-sensitivity.md` |
| No-hint regression: the kernel's own selftest BPF programs, vanilla against patched | 3,341 programs from 779 objects; 3,338 identical (verdict, errno, instructions processed, states, message); 3 differ only by a BTF type id in an error message | `tables/selftests.md` |
| Patch size | 593 lines added, 1 removed, in six files | `../kernel/hints.patch` |

Findings and limits.
* The 6.12 port had a fourth unsound accept that the 7.2.8 prototype did not have, and that ordinary fuzzing missed (0 of 93,000 loads):
  6.12 never marks the scalar arguments of a global call as read, so a checkpoint at the call treated the argument as unused and pruned a
  later path that violated the contract. Only a run with a checkpoint at every prune point (`--state-freq`) finds it. The fix marks the
  checked register as read. A second 6.12 rule came out of the same analysis: a generalisation must not count as a write for liveness.
* Nothing guarantees there is no fifth hole.
* Not tested: a loader with `CAP_BPF` but without `CAP_PERFMON` (the speculative-execution sanitation path). The `bpf_throw` case was
  argued by reading the code, not tested.
* v1 and holes-v1 are test kernels, not releases. `kernel/variants/v1.patch` was reconstructed for this tree from the description
  "the shipped patch without the read marks in the contract checks"; it was not byte-compared with the original v1 build.
