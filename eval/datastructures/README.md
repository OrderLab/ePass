# datastructures: pointer-based data structures on several heap backends

One source file holds a linked list, an unbalanced binary search tree, a hash table and one free-list allocator with a real
`free`. A thin layer (`src/backend.h`) selects where the memory comes from, so every column runs the same algorithm and the same
allocator. Everything runs as a sleepable `BPF_PROG_TYPE_SYSCALL` program through `BPF_PROG_TEST_RUN`; a batch is timed inside the
program with `bpf_ktime_get_ns()`.

Evaluation kernel: vanilla Linux 6.12.120 in a guest (see `../kernels/`). 7.2.8 columns in some tables come from an earlier run of
the same benchmark on a different guest; the staged scripts do not regenerate them (see "Not reproducible here").

## Backends (column names in the tables)

| name | what |
|---|---|
| `Kf`, `Ks` | kernel module, same allocator (`Kf`) or `kmem_cache` (`Ks`); plain C pointers (`kmod/`) |
| `A`, `Ap` | BPF arena, pages populated on demand (`A`) or preallocated in chunks (`Ap`) |
| `Ad`, `Ade` | arena plus the same per-object checks as `D` (generation tag in pointer bits, shadow table in an array map); `Ade` elides repeated checks |
| `B` | map heap, direct addressing: `heap_base + (off & MASK)` on one large array-map value (4 instructions per dereference, no helper call) |
| `Bn` | like `B` with common-subexpression elimination defeated (what a pass that rewrites each access alone would emit) |
| `C`, `Cc` | map heap with one array-map lookup per access, inlined by the verifier (`C`) or as a real helper call (`Cc`) |
| `D`, `De` | map heap with per-object checks (bounds, use-after-free, double free); `De` elides repeated checks |
| `N` | kernel-native structures: `bpf_list_head`, `bpf_rb_root`, hash map. On 6.12 the rbtree accessors `bpf_rbtree_root/left/right` do not exist, so there is no keyed tree lookup; `bst_first` and `bst_delmin` stand in and are not comparable to `bst_find` |
| `Bch`, `Ach` | `B`/`A` with one `can_loop` per 64 list nodes instead of per node (cost of `may_goto` in the traversal loop) |

The map-heap backends are hand-lowered macros whose bytecode was inspected; the heap pass itself does not exist on the v2 core.
KFlex was not measured.

## Layout

| path | content |
|---|---|
| `src/` | `common.h` (shared constants, key permutation, test_run context), `ds.h` (list, BST, hash table, allocator), `backend.h` (backend selection), `bench_progs.h`, `bench.bpf.c`, `native.bpf.c` (backend N), `dsbench.c` (static user-space driver; `-L` load statistics, `-S` injected-error tests only) |
| `kmod/` | out-of-tree kernel-module baseline (`Kf`, `Ks`), builds against the 6.12.120 build tree |
| `probes/` | small feature probes: which program types may call `bpf_arena_alloc_pages`, arena creation limits and allocation behaviour, `may_goto` budget, which native graph kfuncs exist |
| `Makefile` | builds all objects, the driver, the module (`make kmod`), the probes (`make psrc`); output goes below `$EVAL_OBJS/datastructures` |
| `scripts/` | `run-all.sh` and `rounds.sh` (measurement rounds in a guest), `make-tables.py` (round data to tables), `static.py`, `static_cmp.py`, `footprint.py`, `loopmech.py`, `innerloop.py`, `agg.py`, `derefs.sh` (analysis), `guest.sh` (ssh/scp helper) |
| `results/tables/` | the result tables (below) |
| `results/probes/` | outputs of the feature probes (kernel verdicts, heap-size limits) |
| `arena-notes.md` | what arena does on 6.12, with kernel source references and the probe results they rest on |

Third-party headers are not copied: the objects include `bpf_experimental.h` (`can_loop`, `bpf_obj_new` and friends) from the 6.12.120
selftests (`$EVAL_KSRC/linux-6.12.120/tools/testing/selftests/bpf`), libbpf headers and `vmlinux.h` from `$EVAL_KART/6.12`
(made by `kernels/`), and the driver links libbpf 1.8 (`$EVAL_LIBBPF_STOCK`).

## How to run

```sh
. eval/env.sh
cd eval/datastructures
make && make extra && make probes probes2 && make wa && make v4 && make k66 probes66 && make kmod psrc
../kernels/vm.sh up g612c                      # a quiet 6.12.120 guest (4 vCPU)
scripts/guest.sh ssh "mkdir -p ~/$EVAL_GUEST_DIR/datastructures/obj"
scripts/guest.sh put obj "$EVAL_OBJS"/datastructures/build/*.bpf.o
scripts/guest.sh put . "$EVAL_OBJS"/datastructures/build/dsbench "$EVAL_OBJS"/datastructures/build/kmod-build/kmod/e_ds_kmod.ko
scripts/rounds.sh 1 10 240                     # ten rounds, 21 repetitions each, results in $EVAL_RAW/datastructures
python3 -I scripts/make-tables.py results/tables   # reads $EVAL_RAW/datastructures (override with DS_RESULTS)
```

`dsbench -L -D <dumpdir> obj...` writes the load statistics (verifier instructions, translated instructions, JIT bytes) and the JIT
images that `scripts/static.py` and `scripts/derefs.sh` read; `dsbench -S obj...` runs the seven injected-error tests. The driver and
the module pin themselves to the guest's last vCPU (`-c 3` in a 4-vCPU guest).

Time: building takes about a minute; one round is about 25 s of guest time; ten rounds spaced 4 to 7 minutes apart take about an
hour. Objects, driver and module are small (a few MB); no kernel build is needed beyond `kernels/`.

## Result files

| file | holds |
|---|---|
| `results/tables/t0_headline.md` | median ns per operation, every backend, 6.12.120 with the 7.2.8 value in brackets (main table) |
| `results/tables/t1_main.md`, `t2_cv.md` | median (min) per cell; coefficient of variation and round-to-round spread |
| `results/tables/t3_ratio_A.md`, `t4_ratio_B.md`, `t5_ratio_Ap.md` | ratios to arena, to the direct map heap, to preallocated arena |
| `results/tables/t3c_ratio_within_round.md` | the same ratios computed inside each round (common-mode noise cancels) |
| `results/tables/t7_checks.md` | cost of the per-object checks (`D/B`, `De/B`, `Ad/Ap`) |
| `results/tables/t10_safety.md` | seven injected errors per backend: which backends trap (retval -14) and which stay silent |
| `results/tables/t8_static.md`, `t8b_static_vs728.md`, `t13_deref_counts.md`, `deref_*` | bytecode, translated and JIT sizes; instructions per dereference |
| `results/tables/t11_footprint.md` | kernel memory of the maps of each object |
| `results/tables/t12_loop_mechanism.md` | `may_goto` loops against open-coded-iterator loops (same source built for 6.6, run on 6.12) |
| `results/tables/t6_rounds.md`, `notes.txt` | per-round medians with host load; consistency checks (all `*_find` checksums equal across backends, zero error counts) |
| `results/tables/t9_vs728.md`, `t9b_ratio_diffs.md`, `t3b_*`, `t4b_*` | 6.12.120 against the earlier 7.2.8 run |
| `results/probes/` | arena allocation context (13 program types), arena limits, `may_goto` budget, native kfunc availability, heap-size limits, 6.6.163 load checks |

## What the numbers say (from the tables, 6.12.120)

* With the same allocator a kernel module is the fastest backend in every row (`Kf`).
* The direct map heap `B` is within 1.0 to 1.25 times the arena on compute-bound rows and never faster; the lookup-per-access
  variants cost about 1.8 times the arena on list traversal when the verifier inlines the lookup (`C`) and about 2.5 times as a real
  helper call (`Cc`), and about 3 times (`C`) on allocate/free (`t3c_ratio_within_round.md`).
* Seven injected errors (use-after-free read and write, out-of-object read, double free, wild pointer, NULL, an alias 2^32 away): arena
  and the plain map heap run through all seven silently; `D`/`De` trap 7 of 7, `Ad`/`Ade` trap 6, `C`/`Cc` trap 2. The outcomes are
  identical in every round.
* `bpf_arena_alloc_pages` is sleepable-only on 6.12: rejected in xdp, tc, kprobe, raw_tp, fentry, lsm and iterator programs, accepted
  in syscall, `lsm.s`, `uprobe.s`, `iter.s` programs (`results/probes/arena_ctx_per_prog.txt`). A map heap can allocate from any of them.
* Largest directly addressed heap on 6.12 with a power-of-two mask: 512 MiB; the compare-and-trap form needs a `barrier_var` on
  this kernel.

## Caveats

* The host was shared: absolute nanoseconds drift 20 to 30 percent between rounds (`t6_rounds.md`, `t2_cv.md`). Ratios inside one
  round hold to a few percent; quote ratios, not absolute values. All 176 cells compared against the earlier 7.2.8 run lie inside
  the round spread (marked `~` in `t9_vs728.md`).
* One guest, no host-side CPU isolation; the module taints the guest (4096).
* The heap pass is not implemented on the v2 core: the map-heap columns are hand-lowered macros.
* KFlex was not measured; arena ASAN needs a newer LLVM and was not run.
* On 6.12 the native rbtree has no keyed lookup or delete; `N` has no `bst_find` or `bst_del` row.
* `may_goto` budget measured with `probes/may_goto_budget.bpf.c`: 8,388,608 iterations per program invocation, shared by all
  `can_loop` loops of the invocation (`results/probes/may_goto_budget.txt`).
* Unexplained observation: in one shared arena, a 64-page allocation returned a range reaching one page past `max_entries` after a
  sequence containing a 0-page allocation and a free of a never-allocated range (`results/probes/arena_fault_shared_arena.txt`). Fresh
  arenas behave (`arena_fault.txt`) and the benchmark never makes either call. It may be a kernel bug or a test artefact.
* The map-heap variants built with iterator loops (`make k66`) load and run on 6.6.163 (load verdicts in `results/probes/k66_*.txt`); their
  checksums and the seven safety outcomes equal 6.12's in the raw round data, which is not staged. Timing on 6.6 was not claimed.

## Not reproducible here

* The 7.2.8 columns (`t3b`, `t4b`, `t9*`, the bracketed values of `t0`, half of `t3c` and `t7`) come from four rounds of the earlier
  version of this benchmark on a 7.2.8 guest. `make-tables.py` reads them from `DS_RESULTS_728` if you have such rounds; without it
  every 7.2.8 cell is `-`.
* The raw per-round JSON lines (about 11 MB) are not staged; the tables are the staged result. `make-tables.py` was run against
  them and reproduces the staged tables (only the labels of the 7.2.8 columns were reworded).
