# hints-real: verifier hints for real programs, found by the search driver, carried in the object, sent by libbpf

The kernel channel of [`../hints/`](../hints/README.md) (on ePass-kernel branch `linux-6.12-epass`, `CONFIG_BPF_HINTS`)
takes checked advice with `BPF_PROG_LOAD`. This directory measures the pipeline that produces and delivers it with the
repository's own code, on real programs, without changing a byte of them:

    epass-tune --records (search, the kernel's verifier as the oracle)
        -> .epass.hints section in the object (epass-tune --write-hints)
        -> ePass-libbpf places the records in the program it loads and sends them
        -> the verifier checks and uses them

The program loaded is always the original bytecode; no ePass request is made anywhere (policy `mode=optin`). How the
three parts work: [`docs/v2/USAGE.md`](../../docs/v2/USAGE.md#repair-and-search-drivers-epass-repair) (search driver and
libbpf) and `core-rs/epass-repair/src/hints.rs` (section format).

Kernel: Linux 6.12.120 with the hint channel (`linux-6.12-epass`, built from the vanilla guests' configuration plus that
tree's `kernel/configs/epass.config`) in disposable QEMU; the unmodified 6.12.120 guest of `../kernels/` for part D.
Loader: `tools/hpload.c`, a plain `bpf_object__open_file` + `bpf_object__load` that asks for nothing hint-specific
(it only observes the system call), linked against the repository's libbpf (`hpload`) and against the same libbpf
without the hint section (`hpload-stock`, the "stock" load of every table). Search: `epass-tune --records -b 400 -s 240`.

## Results

| question | result file | script | headline |
|---|---|---|---|
| A. the earlier measurement's table, from the pipeline | `results/tableA.md`, `.tsv` (sets of `sets/A.tsv`); `results/tableX.md`, `.tsv` (`sets/X.tsv`) | `vm/guest-pipeline.sh` (staged by `scripts/stage.py`), `scripts/table-a.py` | 56 of 56 rejected `tracexec` programs repaired (16 that ePass cannot compile), BCF 32 of 32 improved (median 50,851 -> 10,008), 4 iterator selftests 17,523 -> 49, 1 of 25 complexity rejections; against the earlier measurement: within 2 % on 95 programs, better on 4, worse on 2 (24 where neither has a result) |
| offset test: does every record land on the instruction it was made for? | `results/mapping.md` | `vm/guest-pipeline.sh` with `MODE=all`, `scripts/table-mapping.py` (`check-mapping.py` per program) | 22,393 records of 337 programs (177 with several functions, 301 subprograms at different slots in different programs): 22,393 on the instruction the search saw, 0 elsewhere |
| B. the original program runs | `results/B-code.md` | `scripts/table-b.py` over the tables of A, `vm/guest-exp.sh` (earlier record sets), `vm/guest-diff.sh` | 127 of 127 programs loaded both ways: same xlated program and JIT size; test runs identical on 45 of 45 |
| C. nothing changes without records | `results/C-nosec.md`, `results/CE-nosec.md` | `vm/guest-nosec.sh` (staged by `scripts/stage-nosec.py` over `../corpus/matrix/results/known_good.txt`), `scripts/cmp-nosec.py` | 2,645 of 2,645 programs: verdict, errno, count, xlated hash, JIT size, number of loads and the `BPF_PROG_LOAD` attributes identical |
| D. degradation on unmodified 6.12.120 | `results/D-vanilla.md`, `results/D-vanilla-X.md`, `results/wrong-records.md` | `scripts/run-vanilla.sh` (`vm/guest-vanilla.sh`), `scripts/cmp-vanilla.py`; `scripts/stage-wrong.sh`, `vm/guest-wrong.sh`, `scripts/table-wrong.py` | 335 of 335 programs: verdict, count and code equal to stock; programs with records: 2 loads (`-E2BIG`, then without), the second with the stock attributes |
| wrong records | `results/wrong-records.md` | as above | nine cases on both kernels, all load as stock |
| E. records across builds | `results/E-transfer.md`, `results/E-keys.md` | `scripts/stage-transfer.sh`, `vm/guest-transfer.sh`, `scripts/table-e.py`; `scripts/transfer-keys.py` (no load) | of 4,640 record placements into other builds 616 (13 %) pass libbpf's check; 96 of 840 stock-rejected programs repaired, 176 improved, none lost |
| the ePass hook | `results/hook-modes.md` | by hand (`hpload -v` under the hook variables) | records go with the original program only |

Raw output (reduced): `results/raw/search.tsv` (SUMMARY, KEPT and HINT lines of every search), `results/raw/loads.txt`
(RESULT line of every load of A and X). The records themselves, per object as written into its section (text form of
`epass-tune --show-hints`): `records/pipeline/`. The earlier measurement's per-program counts: `reference/earlier.tsv`.

### A. Per set (from `results/tableA.md`, `results/tableX.md`)

| set | programs | stock | earlier best: repaired / improved, median (range) | pipeline: repaired / improved, median (range) | pipeline vs earlier: better / tie / worse | records | search loads | search s |
|---|---|---|---|---|---|---|---|---|
| tracexec release, rejected | 28 | 28 rejected | 28 repaired, 3,919 (3,686 - 4,740) | 28 repaired, 3,926 (3,686 - 4,740) | 0 / 28 / 0 | 2 | 69 (63 - 69) | 19 (12 - 22) |
| tracexec debug, rejected, ePass compiles | 12 | 12 rejected | 12 repaired, 3,998 (3,959 - 4,645) | 12 repaired, 4,006 (3,967 - 4,653) | 0 / 12 / 0 | 2 | 82 (77 - 87) | 17 (15 - 18) |
| tracexec debug, rejected, ePass cannot compile | 16 | 16 rejected | 16 repaired, 4,017 (3,978 - 4,058) | 16 repaired, 4,017 (3,978 - 4,058) | 0 / 16 / 0 | 2 | 83 (82 - 84) | 25 (23 - 30) |
| tracexec release near the limit | 8 | 925,949 (923,889 - 928,009) | 8 improved, 3,788 (3,759 - 3,819) | 8 improved, 3,713 (3,627 - 3,799) | 4 / 4 / 0 | 6 (2 - 10) | 70 (69 - 71) | 20 |
| BCF, 32 distinct bytecodes | 32 | 50,851 (45,055 - 117,665) | 32 improved, 10,008 (6,517 - 26,636) | 32 improved, 10,008 (6,517 - 27,523) | 0 / 30 / 2 | 6 (6 - 19) | 278 (251 - 400) | 5 (3 - 7) |
| the four iterator selftests | 4 | 17,523 (17,022 - 21,037) | 4 improved, 49 (48 - 71) | 4 improved, 49 (48 - 71) | 0 / 4 / 0 | 2 (1 - 2) | 13 (6 - 13) | 0 |
| complexity rejections, 25 distinct | 25 | 25 rejected | 1 repaired, 81,382 | 1 repaired, 81,382 | 0 / 1 / 0 | 1 | 12 (0 - 400) | 0 (0 - 91) |
| tracexec release, load at 775k-783k | 24 | 778,685 | 24 improved, 3,593 (3,563 - 3,625) | 24 improved, 3,439 (3,409 - 3,471) | 24 / 0 / 0 | 10 | 66 (64 - 66) | 16 (13 - 19) |
| tracexec debug, load at 793k-959k, ePass cannot compile | 32 | 932,456 | 32 improved, 3,882 (3,471 - 3,985) | 32 improved, 3,882 (3,317 - 3,985) | 12 / 20 / 0 | 2 (2 - 10) | 81 (78 - 85) | 26 (21 - 38) |
| reference set, top 100 | 100 | 1,394 | 15 improved | 14 improved | 3 / 96 / 1 | 1 (1 - 8) | 9 (0 - 400) | 0 (0 - 240) |
| reference programs with subprograms | 47 | 6,396 | 20 improved | 12 improved | 0 / 38 / 8 | 1 (1 - 3) | 35 (0 - 283) | 0 (0 - 14) |
| reference programs with callbacks | 7 | 1,059 | 2 improved | 1 improved | 0 / 6 / 1 | 2 | 14 (0 - 59) | 0 |

The search's own load of the original equals the stock load on 125 of 125 programs of A, and the pipeline's load
through libbpf equals the search's best on 101 of 101 programs with records; every one of them needed one load, and
libbpf dropped no record.

**Where the pipeline is better.** Near-limit and 775k-783k `tracexec` programs (28) and 12 debug programs: the
refinement step adds full-range records for r1 to r5 at a kept record's instruction (the earlier measurement found
that the helper call of the rewrite's `rand` idiom, which clobbers r1 to r5, explains this gap and closed it only on
a variant kernel); 3 reference programs.

**Where it is worse.**
* BCF `bcf000`, `bcf001` (27,523 and 22,534 against 26,636 and 21,303; 3.3 % and 5.8 %): the search stopped at its
  budget of 400 loads; with 800 loads it ends at 27,498 and 22,534, so the budget is not the cause. The earlier bests
  came from other searches over the same candidates (`bcf001`: a search with the [0, 2^32-1] range from the start);
  loaded through this pipeline the earlier record sets give 26,636 and 21,303 again (`results/B-code.md` run), so the
  records exist and the greedy search takes another path to a local minimum.
* Reference programs (9 rows of `results/tableX.md`): `struct_ops` programs (sched_ext, TCP congestion control) and one
  LSM program. The search driver's loader does not set their attach target, the kernel refuses the original before the
  verifier runs (errno 524, 22) and `--records` stops with exit status 4; the earlier measurement loaded them with a
  libbpf-based loader. The rewrite search has the same limit (the published search tables list these programs as not
  loadable by the driver). Not a property of the records.

### B. The loaded code

With the pipeline's records, all 127 programs that load with and without their records have the same xlated program
(hash, `ld_imm64` immediates masked) and JIT image size. With the earlier measurement's record sets (loaded through the
same pipeline after re-keying them to function and offset, `scripts/earlier2text.py`), 42 of 44: `bcf000` and `bcf001`
are 35 instructions longer (3,668 -> 3,703 xlated, 18,750 -> 18,946 bytes JIT). The extra instructions are original
code: a conditional branch the stock verifier proves one-sided and the block of 34 instructions behind it, which the
verifier removes as dead (never visited); under those records the branch's condition is no longer decided, so the
block is visited and kept (the block occurs verbatim at instructions 3,376-3,409 of the program). The test runs: of
181 programs with records, 45 have a program type with a side-effect-free test run; on the 42 differential inputs of
`epass-tune --diff` the return value and output packet are identical on every input in 45, and the map contents
in 45 (the guest must have one CPU: with two, per-CPU map contents differ from run to run, records or not).

### C, D, wrong records

Without the section the repository's libbpf sends the attributes it sent before byte for byte (2,645 known-good
programs, plain open and the search driver's map handling). On unmodified 6.12.120 every program with records takes
one more load (`-E2BIG` with the records, then the stock load); 335 programs: verdict, count, xlated program and JIT
size as stock. Deliberately wrong records (`results/wrong-records.md`): a contract on the entry function (the kernel
answers `-EINVAL`), a record made for another opcode, one on the second half of an `ld_imm64`, past the end of its
function, for a function or a program that does not exist, a record on r10 (applied 0, ignored 1), a section with a bad
magic, and a record at every candidate of `bcf001` (the verifier then rejects): every case loads with the stock verdict,
count and code, with at most two loads.

### E. Records across builds

The records of one `tracexec` build put unchanged into another (`results/E-transfer.md`): 616 of 4,640 placements pass
libbpf's check (function and offset exist, same opcode and registers); 96 of the 840 target programs the stock verifier
rejects are repaired, 176 others improve, none get worse; only 76 transfers are as good as the target's own search.
Between release and debug builds of the same commit and compiler nothing is placed. A context key (the record's
instruction window, 4 before and 8 after, found once in the same function) would place 800 (17 %), and not one between
two compiler versions of the same commit and flavour (`results/E-keys.md`): instruction selection and register
allocation change. A key that survives a rebuild has to name the source construct and the variable, not the
instruction: the join's source line and column (BTF line info has them) plus the variable the register holds there
(only DWARF location lists have it), with the search's result re-checked on the new build; or the search is simply run
again per build (about 70 loads and 20 s per `tracexec` program).

## Running

```
. eval/env.sh
export HINTS_REAL_KERNEL=<bzImage of linux-6.12-epass> HINTS_REAL_LIBBPF_STOCK_SRC=<ePass-libbpf without the section>
(cd core-rs && cargo build --release)
eval/hints-real/tools/build.sh                                       # hpload, hpload-stock, progs/mapping.bpf.o
# objects: cost/search (bcf/, cx/, ref/ under $EVAL_COST_OBJS) and cost/tracexec ($EVAL_OBJS/tracexec/<label>/)
python3 -I eval/hints-real/scripts/stage.py eval/hints-real/sets/A.tsv A 3      # stages $HINTS_REAL_WORK/stage-A-{0,1,2}
for k in 0 1 2; do eval/hints-real/vm/run-vm.sh A-$k "$HINTS_REAL_WORK/stage-A-$k" 10800 & done; wait
python3 -I eval/hints-real/scripts/table-a.py eval/hints-real/sets/A.tsv eval/hints-real/reference/earlier.tsv \
    "$HINTS_REAL_WORK/tableA" "$HINTS_REAL_WORK"/raw/A-{0,1,2}           # likewise sets/X.tsv -> X
MODE=all python3 -I eval/hints-real/scripts/stage.py <A.tsv + X.tsv + the three mapping.bpf.o programs> map 3    # offset test
python3 -I eval/hints-real/scripts/table-mapping.py "$HINTS_REAL_WORK/mapping.md" "$HINTS_REAL_WORK"/raw/map-{0,1,2}
python3 -I eval/hints-real/scripts/stage-nosec.py eval/corpus/matrix/results/known_good.txt "$EVAL_OBJS/ref" C 2   # LOPT=-E for CE
eval/hints-real/scripts/run-vanilla.sh g612a A-0 A-1 A-2             # part D on the unmodified guest
eval/hints-real/scripts/stage-wrong.sh; eval/hints-real/scripts/stage-transfer.sh A-0 A-1 A-2; eval/hints-real/scripts/stage-diff.sh A-0 A-1 A-2 X-0 X-1 X-2
SMP=1 eval/hints-real/vm/run-vm.sh diff "$HINTS_REAL_WORK/stage-diff"
```

Every stage boots one VM (2 vCPUs, 4 GiB unless `SMP`/`MEM` say otherwise; the test runs of B with `SMP=1`). Search
time, the sum of the searches' own wall times: A 1,571 s for 125 programs (longest 91 s), X 1,645 s for 196 (longest
240 s, the time cap); with three VMs at a time A took about a quarter of an hour. The other runs were not timed; the
transfer run (1,856 loads, many of them of programs the verifier rejects at a million instructions) is the longest.
Scratch: `HINTS_REAL_WORK` (default `$EVAL_RAW/hints-real`), a few hundred MB.

## Notes and caveats

* "earlier" is a measurement made before this pipeline existed, with the rewrite search's sites translated to records
  and a greedy search over records driven outside the repository, a test loader that patched the system call, and the
  hint prototype kernel (`../hints/kernel/hints.patch`) instead of `linux-6.12-epass`. Its record sets, re-keyed and
  loaded through this pipeline, reproduce its counts within 2 % on 101 of 101 programs of A.
* Records are searched on one kernel for one build of the object (see E). A record that no longer fits is dropped by
  libbpf or ignored by the verifier, and a load that fails with records is repeated without them, so an outdated
  record costs at most one load.
* Stack-slot records are not searched (the compiler's candidate list names registers only). Contracts on global
  functions are not produced by the drivers; `../hints/` has hand-written ones.
* The search driver loads `struct_ops` programs (and one LSM program here) without their attach target and cannot
  search them (exit status 4).
* No program is loaded on the host: the offset unit tests and libbpf's host test (`third-party/ePass-libbpf/tests/epass-hints/`)
  use light-skeleton mode, which makes no `bpf()` call.
