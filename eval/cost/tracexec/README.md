# cost/tracexec: a public "too large" incident, reproduced and repaired

`tracexec` is a public tool whose author documents that its BPF object was rejected as "too large" three times without a source change: after a security backport in the 6.6 LTS series
(6.6.64 to 6.6.69, reverted in 6.6.70), after clang 20/21, and (not reproduced here) after 6.19.4. This directory reproduces the first two on 6.x kernels, finds a third (the 6.12 to 6.18 LTS upgrade, see
`../across-kernels/`), and repairs every rejected release build in user space with the search of `../search/` and no source change.

**Third-party input.** `tracexec` (GPL-2.0-or-later) is fetched by `../fetch.sh tracexec`; its BPF source is compiled by `scripts/mkobj.sh` with the flags of its `build.rs` and libbpf-cargo (read from their source;
no build script, cargo or test is run). Objects: commits `de253446` (v0.8.0), `e50de2f` (v0.13.0, parent of PR #106), `71dc053` (PR #106) x clang 17 to 21 x release/debug (`-DEBPF_DEBUG`).
No `tracexec` user space was built: `tools/ytload.c` is a minimal libbpf loader that sets what `tracexec`'s user space sets in spawn-command mode (rodata `max_num_cpus`, `follow_fork`, `tracee_pid`, `tracee_pidns_inum`; the
`cache` map size). rodata moves the count by about 125 instructions only. The head of the repository (sleepable fentry programs, no-prealloc maps, kprobe fallbacks, `bpf_iter_bits`) was not tested.

**Run.**

```
. eval/env.sh
cost/fetch.sh kernels tracexec headers
cost/tracexec/scripts/mkobj.sh e50de2fce440367ec3daae70bb014104a4dbba08 18 "$EVAL_OBJS/tracexec/e50de2f_c18_rel" rel     # one object; 3 commits x 5 clangs x rel/debug = 30
cost/tracexec/tools/build-loaders.sh                                     # ytload-stock, ytload-epass, exec helpers
cost/lib/build-extra-kernel.sh 6.6.66; cost/lib/vm-extra.sh up g6666 "$EVAL_KBUILD/6.6.66/arch/x86/boot/bzImage" k6666     # likewise 6.6.63 and 6.6.70
cost/tracexec/scripts/run-matrix.sh g612d ytload-stock out.txt e50de2f_c18_rel ...    # verdicts of the unmodified objects; labels as in results/table_repro.md
python3 -I cost/tracexec/scripts/mk_table_repro.py                   # results/table_repro.md
# repair: guest/tune.sh <outdir> <budget> <maxsecs> -- <labels> (search, in the guest; `r1 300 240` for the release objects, `dbg 300 240` for the debug objects), guest/load-default-pipeline.sh (default pipeline through the libbpf hook),
#         scripts/finish-guest.sh <guest> (collect, hook verification, behaviour runs), then mk_tables.py, mk_flips.py, mk_behaviour.py
# flips: guest/flips.sh <labels> (selected cells); run time: guest/runtime.sh <label> 7 (alternating runs, then scripts/mk_runtime.py on the STATS lines, which mk_behaviour.py includes from scripts/runtime_section.md)
# loader retry: guest/autoreload.sh (the eight programs ePass's default pipeline pushes over the limit, loaded with and without LIBBPF_ENABLE_AUTORELOAD=1), then scripts/mk_autoreload.py <its output>
```

Guest-side scripts live in `guest/` (work directory `~/$EVAL_GUEST_DIR/cost/tracexec`, with `bin/` holding the search driver and the loaders, `objs/<label>/tracexec_system.bpf.o`, `workload.sh`, the exec helpers).
Search settings of the measured runs: budget 300, 240 s cap, forget (`guest/tune.sh`); flips on selected cells (`guest/flips.sh`). Raw outputs go to `$EVAL_COST_WORK/tracexec/results/...` (large; not committed).
File names `step1`/`step2`/`step3a`/`step3c` in raw output are the stages: unmodified objects on the main kernels, on the extra 6.6 kernels, default pipeline through the hook, tuned directives through the hook.

**Result files** (`results/`). `table_repro.md` (verdict and instructions processed of the unmodified objects: 3 commits x 5 clangs x release/debug x 5 kernels, with what the public sources claim next to what was reproduced),
`table_repair.md` (default pipeline, baseline, search; verified through the hook; lifter coverage by reason; cost of the search; the debug builds), `autoreload.md` (the eight programs that load without ePass and not with its default-pipeline output, and what the loader's retry does), `headroom.md` (stock versus tuned), `behaviour.md` (events and run-time statistics, original versus
repaired), `flips.md` (the `flip` lever alone and with `forget`), `other_programs_backport_check.md` (139 other near-limit programs on the 6.6.6x kernels and 6.12; list in `sets/backport_check_programs.txt`; computed by hand from
`lib/vrun.py` output, no script),
`trustframe_check.md`, `backport_presence.txt`, `repair_cells.csv`, `repair_cells_debug.csv`, `tune.<guest>.csv` (the 180 searches of the release objects, one row each), `tune.<guest>.dbg.csv` (the 180 searches of the debug objects).

**Headline numbers.** Pre-fix commit `e50de2f` with clang 20 and 21 is rejected on 6.12.120 (1,000,001), with clang 18 and 19 it loads at 777,929 to 782,613; the fix of PR #106 makes clang 20/21 load at 924,058 and 928,138 (7 to 8 % below the
limit). On 6.6.63 and 6.6.70 all 15 release objects load (8,676 to 22,030 instructions); on 6.6.66 all 15 are rejected (at least 95x); on 6.6.163 13 of 15 are rejected and the two that load sit at 996,130 and 997,994.
The search repairs every rejected cell: 35 of 35 (6.6.66: 15, 6.6.163: 13, 6.12.120: 7), ending at 6,020 to 179,292 (6.6.66), 3,884 to 50,525 (6.6.163) and 2,964 to 4,275 (6.12.120) instructions, with 1 to 3 forgetting sites and 3 to 18
extra instructions, 70 to 91 loads per program. The default pipeline alone repairs 8 of 35 cells (to 0.80 to 0.97 million); `flip` alone repairs one. All 45 repaired release objects attach all 10 programs and give the event stream
of the original of the same commit (35 rejected cells plus the cells that load; 10 of them also against the original of the same object on the same kernel). The debug builds are repaired where the lifter compiles them: 9 of the 37 rejected debug cells
(3 on each kernel; the other 28 fall back at the combined-stack check). In the 139 other near-limit programs (108 of which load) the 6.6.64 backport changes nothing: `tracexec` is the only victim in that set.
These numbers were measured on the repository's code with no lifter option; the earlier measurement (merged tree, with the option) gave the same cell outcomes and differs in one program (see Caveats).

**Caveats.**

* **The lifter option.** The first measurement of this study used a lifter option (`trustframe`, an assumption that each function's own frame extent is its stack use; without it ePass fell back on 108 of the 120 big programs of the merged tree).
  The repository has no such option: it bounds how far each function reaches below its pointer arguments, and the release builds compile 150 of 150 (60 of 60 big programs per kernel here). The tables in `results/` were re-measured on the repository's code with no lifter option
  (the scripts pass nothing by default). Compared with the merged tree's run with the option: the 35 rejected cells are repaired in the same way, 179 of 180 searches end at the same program (same processed count, sites and length) on the three kernels; the exception is `de25344_c17_rel` `sys_execveat` on 6.6.66 (179,292 with one site, merged tree
  14,679 with two: the repository's compiler produces the 14,679 program when given both sites, `forget(set:1001:a:e@720)`, but one single-site trial of the greedy search is accepted by the verifier with the merged tree's output and rejected with the repository's output of the same length). Eight programs per kernel (the `71dc053` clang 20 and 21 builds)
  need one load fewer (their all-sites probe is one instruction longer in the repository's output; the final programs are identical). `results/trustframe_check.md` (the option checked against the verifier's stack depth: 280 equal, 8 over-estimated, none under-estimated, for the 288 functions of 8 objects) is the record of the earlier measurement; it cannot be repeated on the repository (no such option), and `scripts/check-trustframe.sh` needs a build that still has it.
* The search driver of these runs is the repository's `epass-tune` (multi-subprogram search, function type information, function-qualified directives are in it).
* **Debug builds.** `results/table_repair.md` ("Debug builds"): with the default pipeline 12 of the 60 big debug programs compile (the three clang 17 objects) and 48 fall back (`combined stack of a call chain could exceed 512 bytes`: the chains are within a few bytes of the 512-byte limit and ePass's own slots could push them over; the check is conservative). The search repairs the three clang 17 cells on every kernel
  (6.6.66: 180,036 to 185,570; 6.6.163: 76,256 to 79,138; 6.12.120: 3,189 to 3,608 instructions); the other rejected debug cells (12 on each 6.6 kernel, 4 on 6.12) cannot be compiled by ePass and stay rejected. The debug cells were searched with the same settings (`-b 300 -s 240`); the repaired debug cells load again through the libbpf hook with the tuned directives (same loader configuration as for the release builds).
* **Run time.** The repaired `sys_execve` costs 4 % more than the original (median of 7 alternating runs on an otherwise idle guest, `e50de2f` clang 18, 6.12.120; 9 % in 21 runs; the earlier measurement on the merged tree gave 12 %), other programs 0 to 8 %; one kernel, one object, a VM on a shared host, and 7 runs
  made while two searches ran on the same guest gave 0.93, so the ratio is known to about +-10 % only. The `rand` idiom (xor with `bpf_get_prandom_u32` twice) was used in 108 of the 180 searches because no frame room was left for the stack idiom (as in the merged tree), and adds a helper call per executed site; a cheaper idiom should remove most of it (not tried).
* **Behaviour comparison.** Compared: the normalised event stream of a fixed workload (execve, execveat with directory and file descriptors, 32-bit exec); every repaired object is compared with the original of the same commit loaded on 6.12.120 (clang 18 release build) and, where the original loads on the same kernel, with that original too.
  Masked: the loader's comm, bit 0x40 of the record flags (a non-sleepable program reading a non-resident user page: racy), the garbage environment of native `execveat` events (`tracexec` reads envp from the wrong register there; identical in original and repaired), and, across VMs, mount ids and inode numbers.
  "Identical" means on that workload only. The event-dump loader (`ytrun`) is not included: its event structure layouts mirror `tracexec`'s `interface.h`. `scripts/mk_behaviour.py` and `scripts/cmp_events.py` compare dumps made with a loader that you write against that header.
* The 6.6.66 kernel (and 6.6.63, 6.6.70) were built with the main kernels' configuration recipe, `HOSTCFLAGS=-Wno-error=...` and `KCFLAGS=-Wno-error` (new clang 21 diagnostics fatal in old trees; sources untouched). The verifier's stack depth of a failed
  verification is partial and under-reports; it is not used as a fact.
* The compilers are Ubuntu clang 17.0.6 to 21.1.8; the incident's CI used clang 18.1.3. Search wall times were measured on shared guests: use the load counts (70 to 91 per program) rather than seconds.
* `table_repro.md` rests on GitHub API data, the stable change logs and the `tracexec` repository history; the author's blog text was read only through a summariser, so only numbers from the primary sources are used.
* With the repository's frame analysis, eight `tracexec` release programs (the `71dc053` clang 20 and 21 builds on 6.12.120) that load without ePass at 924,000 to 928,000 instructions exceed the limit with ePass's default-pipeline output; `results/autoreload.md` repeats this and shows what the loader's retry does: with `LIBBPF_ENABLE_AUTORELOAD=1` libbpf loads the original instructions again after the rejection and all eight load, with the original verifier work.
