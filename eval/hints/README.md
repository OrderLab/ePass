# hints: advice-only verifier hints, and what the stock 6.12 verifier does without them

Kernel: vanilla Linux 6.12.120 (tables also show Linux 7.2.8 in brackets for comparison). Nothing here needs the ePass compiler:
the directory measures a kernel patch of about 600 lines and the bytecode idioms that reach similar results on an unmodified kernel.

## What is measured

1. **Stock verifier behaviour** on small loop, merge and call-chain programs (`progs/`): which programs are rejected, how many
   instructions the verifier processes, which "forgetting" idioms work. 206 programs were also measured on 7.2.8; 182 give the same
   verdict, instruction count and message, 24 differ (6.12 has no static register liveness, an 8-frame call limit, different `may_goto` budget).
2. **A hint channel** (`kernel/hints.patch`, against vanilla 6.12.120): the loader may attach checked advice to `BPF_PROG_LOAD`.
   Two kinds of record: an *invariant* (a register or an 8-byte stack slot at an instruction lies in a range; applied only if the
   verifier's own value is already inside it, so the state can only become more abstract) and a *contract* (argument and return ranges of a
   global function, checked at every call and exit before they are assumed). Wrong advice cannot make the verifier accept an unsafe program.
   Requires `CAP_BPF`. Record format: header comment of `harness/hload.c`; records in `records/`.
3. **Soundness tests of that patch**: negative tests, contract tests, five mutated kernels (the tests must be able to fail), fuzzing, and a
   no-hint regression over the kernel's own selftest programs.

## Where the channel lives now

The channel is now part of the ePass kernel branch `linux-6.12-epass` (OrderLab/ePass-kernel), next to
in-kernel ePass, behind `CONFIG_BPF_HINTS` (enabled by that branch's `kernel/configs/epass.config`); see
[`kernel/README.md`](../../kernel/README.md#verifier-hints). The record format and the verifier code are
those of `kernel/hints.patch`; what differs:

* **Offsets.** There the three fields follow the ePass fields: `hint_info` at offset 192, `hint_info_cnt`
  at 200, `hint_info_rec_size` at 204 (`union bpf_attr` 208 bytes). `kernel/hints.patch` puts them at
  148 to 164, where later kernels have `fd_array_cnt`. Build the loader for that branch with
  `kernel/build.sh uapi-epass <checkout>` and `make -C eval/hints hload-epass`; ePass-libbpf's
  `bpf_prog_load_opts` has the same three fields.
* **ePass.** When in-kernel ePass rewrites a program (`hload --epass` requests it), the kernel drops its
  `GENERALIZE` records and moves its contracts to the new function starts, and drops a contract with a
  function ePass leaves out; when ePass keeps the program, the records apply unchanged.

The numbers in this directory were measured with `kernel/hints.patch` on vanilla 6.12.120 and stay
reproducible with it. The same suite, without an ePass request, gives the same results on
`linux-6.12-epass` (measured 2026-12-08 in the same disposable-QEMU harness, the kernel built from the
same base configuration plus `epass.config`): every RESULT line of the headline, negative, S1,
holes, mutation-test and contract sets (246 loads: verdict, errno, instructions, states, applied and
ignored counters, message, extension and test-run lines), and every per-program counter of the fuzz
sets (199,800 core, 93,000 S1, 48,000 adversarial contract loads, each with and without a checkpoint
at every prune point, and the 42,000-load `s1sf` set: 0 violations) are identical to the published
raw logs; of the 3,341 kernel selftest programs 3,338 give identical lines and 3 differ only in a BTF
type id printed in the message (the kernel has more BTF types). Two of the variants, rebuilt on that
branch, are still caught exactly as here: `v1` by the `s1sf` set (16 violations) and `holes-v1` by the
holes set and the adversarial contract fuzz (76 violations). With an ePass request the unsafe
programs stay rejected and the fuzz finds 0 violations; loads that needed their `GENERALIZE` records
can then fail, and loads that a too-wide record made fail can then pass (each such program is one the
verifier accepts without hints).

The channel is checked advice: invariants (a value's range at an instruction, applied only if the
verifier's own value already lies inside it) and contracts (ranges of a global function's arguments
and return value, checked at every call and exit). It is a research prototype with the soundness
conditions and caveats below. The records here are written by hand or by the generators in
`harness/`; records for real programs, found by `epass-tune --records` and carried in the object, are
in [`../hints-real/`](../hints-real/README.md).

## Layout

| path | content |
|---|---|
| `kernel/hints.patch` | the patch against vanilla 6.12.120 (6 files, +593 / -1), with which every number here was measured; the channel itself now lives on `linux-6.12-epass` (above) |
| `kernel/variants/*.patch` | test kernels, applied on top of the patched tree: `m1-backtrack`, `m2-s1-prec`, `m3-liveness`, `m4-narrow` (one deliberate unsound edit each), `holes-v1` (earlier contract code with three known holes), `v1` (no read mark in the contract checks; reconstructed, see `results/soundness.md`) |
| `kernel/build.sh` | copy the 6.12.120 source, apply the patch, build the kernels (`prepare`, `build`, `variants NAME...`, `all`); `uapi-epass TREE` installs the header of a `linux-6.12-epass` checkout for `hload-epass` |
| `progs/` | the test programs (clang, `-mcpu=v4`), one file per scenario family; `Makefile` builds them and the loader |
| `records/` | hint records, one file per test (106 files, 95 regenerated by `harness/gen-*.py`, 11 written by hand: `neg-prec-stack2`, `s1h-*`) |
| `harness/hload.c` | loader: loads each program of an object on its own, prints verdict and statistics, attaches hints by wrapping `syscall()`, can test-run and fuzz; `--epass` requests in-kernel ePass on `linux-6.12-epass`, `--cap-bpf` keeps only CAP_BPF and CAP_NET_ADMIN, `--vinsns` adds the kernel's verified instruction count |
| `harness/` (rest) | `gen-hints.py`, `gen-neg.py`, `gen-s1.py` (records and command lists from the compiled objects), `build-selftests.sh`, `gen-selftests-cmds.sh`, stock-kernel runs (`run-stock.sh`, `run-rt.sh`, `guest.sh`), table builders (`cmp72.py`, `tab.py`, `pairs.py`, `rtsum.py`, `summ-neg.py`, `mutmatrix.py`, `holes-table.py`, `fuzz-table.py`, `cmp-selftests.py`), `reduce-log.sh` |
| `vm/` | disposable-QEMU harness (`run-vm.sh`, `stage.sh`, `run-set.sh`, `run-mutations.sh`, `run-batch2.sh`) and the command lists `vm/cmds/cmds-*.txt` |
| `results/headline.md` | the stock / in-band idiom / hint table |
| `results/soundness.md` | the soundness test summary |
| `results/tables/` | per-family tables (6.12 next to 7.2.8), hint-versus-stock, holes, mutation matrix, fuzz sensitivity, selftest regression, run-time cost |
| `results/raw/` | reduced raw output: RESULT lines of the stock runs, command/RESULT/FUZZ/VIOLATION lines of the VM runs (boot messages and verifier logs removed) |
| `results/reference-7.2.8/` | the 7.2.8 stock results and hint-prototype logs that `cmp72.py` and `headline.md` compare against |
| `third-party.tsv` | external inputs (kernel source, libbpf) |

## Requirements

`. eval/env.sh` first. Needs: the 6.12.120 source and its `config`/headers from `kernels/` (`EVAL_KSRC`, `EVAL_KART`, `EVAL_KHDR`), clang 21
(`EVAL_CLANG`), libbpf 1.8 built statically by `corpus/matrix/build-tools.sh` (`EVAL_LIBBPF_STOCK`), `qemu-system-x86_64` with KVM, `busybox`,
`cpio`, a host C compiler. Scratch space: `HINTS_WORK` (default `$EVAL_WORK/hints`): 1.7 GB for the patched source copy, about 3.6 GB for the kernel build
directory (all variants share it), 160 MB for the selftest objects, a few MB per kernel image. For the stock-kernel runs, a 6.12 guest
from `kernels/` (`HINTS_GUEST`, default `g612b`).

## Running

```
. eval/env.sh
eval/hints/kernel/build.sh prepare            # source copy + patch + patched uapi header for the loader
make -C eval/hints                            # loader (hload) and BPF objects in $HINTS_WORK
eval/hints/kernel/build.sh build              # patched kernel -> $HINTS_WORK/kernels/bzImage-v2
eval/hints/kernel/build.sh variants v1 holes-v1 m1-backtrack m2-s1-prec m3-liveness m4-narrow   # test kernels (or: build.sh all)

# stock verifier, in a 6.12 guest (kernels/vm.sh up g612b first)
eval/hints/harness/guest.sh push "$HINTS_WORK/bin/hload" "$HINTS_WORK"/progs/out/*.o
eval/hints/harness/run-stock.sh l1 l2f l2h l3 l4 l5 l6 p1 p1f p2 p2n s1      # -> $HINTS_RESULTS/stock-*.txt
eval/hints/harness/run-rt.sh                                                 # run-time cost

# patched kernel and mutated kernels, in disposable QEMU (no network); logs -> $HINTS_RESULTS/vm-NAME-TAG.log
eval/hints/vm/run-set.sh v2 "$HINTS_WORK/kernels/bzImage-v2" ab c3 c4 s1 neg
eval/hints/vm/run-mutations.sh
eval/hints/vm/run-batch2.sh                    # needs build-selftests.sh and gen-selftests-cmds.sh first

# tables from raw output (to rebuild from the committed data: HINTS_RESULTS=eval/hints/results/raw)
python3 -I eval/hints/harness/cmp72.py --short stock-l5 ; python3 -I eval/hints/harness/mutmatrix.py v2,v1,m1-backtrack,m2-s1-prec,m3-liveness,m4-narrow mut,mut2,mut3,neg diff
```

`HINTS_RESULTS` (default `$HINTS_WORK/results`) is where runs write and table scripts read. Wall-clock times were not recorded; the
scripts' timeouts bound them (900 to 3000 s per VM boot, the long ones being the fuzz and selftest sets). Compile-only steps never load a program on the host; every load happens in a guest or a disposable VM.

## Notes on method

* **Loader.** All programs are XDP, loaded by root with log level 4 (statistics). `hload` is compiled against the patched UAPI header;
  without `-H` it sends nothing extra, so one binary serves the stock and the patched kernels. The stock kernel rejects a hinted load
  with `-E2BIG`.
* **"In-band" idioms** (`progs/l5*.bpf.c`, `l2f`, `l6`, `p1f`, `p1a`, `p2`): bytecode that makes the verifier forget a value and re-learn a
  weaker fact from an explicit compare, on an unmodified kernel.
* **Mutation and holes kernels** exist to show that the tests can fail. `BPF_F_TEST_STATE_FREQ` (`--state-freq`) creates a checkpoint at every
  prune point; some holes appear only with it.
* **`progs/common.h`** needs `can_loop` / `cond_break` from the kernel selftests (`bpf_experimental.h`). They are not redistributed: the
  Makefile extracts them at build time into `$HINTS_WORK/gen/inc/may_goto.h`. The disassembly of all 23 objects built this way is identical to
  the objects that were measured.

## What the stock 6.12.120 verifier does (measured with these programs)

* A counter that indexes memory or is compared with a constant is marked precise and never widened: a plain counted loop is unrolled and
  rejected at a million iterations (6 instructions per iteration, limit at 166,666). `may_goto` alone does not help a precise counter.
* Nested `may_goto` loops load at 10 x 10 and are rejected at 100 x 100: acceptance depends on where the verifier places a checkpoint.
* "The sequence of 8193 jumps is too complex" is the pending-branch stack, not path length.
* Diamonds whose merged value later indexes an array cost about 11.5 x 2^K instructions (K = 16: 753,662; rejected from K = 17).
* Static callees are verified once per call path (a depth-4 chain with fan-out: 162,010 instructions against 179 with global callees); at most
  8 call frames (7.2.8: 16).
* No static register liveness: loops cost one extra iteration to converge (+11 to +17 instructions; a nested case 249 against 51).
* Which forgetting idiom works depends on the version: an unaligned half-slot round trip forgets, an aligned one keeps the bounds; `x ^= u; x ^= u`
  forgets at merges but not for a loop counter; a start value `u - u` works in loops.
* `bpf_for` verifies in 49 instructions for any N and costs about 1.2 ns per iteration, a `may_goto` loop about 0.47, a plain loop about 0.25
  (`results/tables/rt-summary.md`, a shared VM: ratios only).
* The `may_goto` budget is 8,388,608 iterations per function invocation, shared by all `may_goto` loops of that function (`progs/mgb.bpf.c`,
  endless loop returns 8,388,608). This single measurement is not in the committed results.

## Caveats

* The patch has had four unsound accepts found after tests passed (three on the 7.2.8 prototype, one new on 6.12 that 93,000 ordinary fuzz loads
  missed). Nothing guarantees there is no fifth. The `CAP_BPF`-without-`CAP_PERFMON` path was untested here; on `linux-6.12-epass`
  `hload --cap-bpf` (only CAP_BPF and CAP_NET_ADMIN) runs the negative, contract, holes and core fuzz sets with no unsafe program
  accepted. The `bpf_throw` case was argued, not tested.
* Wall-clock figures (verification time, run time per iteration) come from shared virtual machines; the instruction counts and verdicts of these
  programs were the same in every repetition. (Not every program's are: the kernel selftest program `test_cls_redirect_subprogs` gets
  59,980 verified instructions in 580 of 600 loads on unmodified 6.12.120, otherwise 59,971, 59,984 or 59,993.)
* `results/tables/hint-vs-stock-v2.md` is partly assembled by hand (see `results/headline.md`).
* The 7.2.8 side is a first, separate prototype of the same idea, not re-run here.
