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
# repair: guest/tune.sh <outdir> <budget> <maxsecs> -- <labels> (search, in the guest), guest/load-default-pipeline.sh (default pipeline through the libbpf hook),
#         scripts/finish-guest.sh <guest> (collect, hook verification, behaviour runs), then mk_tables.py, mk_flips.py, mk_behaviour.py
```

Guest-side scripts live in `guest/` (work directory `~/$EVAL_GUEST_DIR/cost/tracexec`, with `bin/` holding the search driver and the loaders, `objs/<label>/tracexec_system.bpf.o`, `workload.sh`, the exec helpers).
Search settings of the measured runs: budget 300, 240 s cap, forget (`guest/tune.sh`); flips on selected cells (`guest/flips.sh`). Raw outputs go to `$EVAL_COST_WORK/tracexec/results/...` (large; not committed).
File names `step1`/`step2`/`step3a`/`step3c` in raw output are the stages: unmodified objects on the main kernels, on the extra 6.6 kernels, default pipeline through the hook, tuned directives through the hook.

**Result files** (`results/`). `table_repro.md` (verdict and instructions processed of the unmodified objects: 3 commits x 5 clangs x release/debug x 5 kernels, with what the public sources claim next to what was reproduced),
`table_repair.md` (default pipeline, baseline, search; verified through the hook; lifter coverage by reason; cost of the search), `headroom.md` (stock versus tuned), `behaviour.md` (events and run-time statistics, original versus
repaired), `flips.md` (the `flip` lever alone and with `forget`), `other_programs_backport_check.md` (139 other near-limit programs on the 6.6.6x kernels and 6.12; list in `sets/backport_check_programs.txt`; computed by hand from
`lib/vrun.py` output, no script),
`trustframe_check.md`, `backport_presence.txt`, `repair_cells.csv`, `tune.<guest>.csv` (the 180 searches, one row each).

**Headline numbers.** Pre-fix commit `e50de2f` with clang 20 and 21 is rejected on 6.12.120 (1,000,001), with clang 18 and 19 it loads at 777,929 to 782,613; the fix of PR #106 makes clang 20/21 load at 924,058 and 928,138 (7 to 8 % below the
limit). On 6.6.63 and 6.6.70 all 15 release objects load (8,676 to 22,030 instructions); on 6.6.66 all 15 are rejected (at least 95x); on 6.6.163 13 of 15 are rejected and the two that load sit at 996,130 and 997,994.
The search repairs every rejected cell: 35 of 35 (6.6.66: 15, 6.6.163: 13, 6.12.120: 7), ending at 6,020 to 170,238 (6.6.66), 3,884 to 50,525 (6.6.163) and 2,964 to 4,275 (6.12.120) instructions, with 1 to 3 forgetting sites and 3 to 18
extra instructions, about 80 loads per program. The default pipeline alone repairs 8 of 35 cells (to 0.80 to 0.97 million); `flip` alone repairs one. All 45 repaired release objects attach all 10 programs and give the event stream
of the original of the same object (35 rejected cells plus the cells that load). In the 139 other near-limit programs (108 of which load) the 6.6.64 backport changes nothing: `tracexec` is the only victim in that set.

**Caveats.**

* **The lifter option.** The repair was measured with the lifter option `trustframe` (`GOPT_ARGS` for `guest/*.sh`, `EVAL_EPASS_GOPT` for the popt files), an assumption that each function's own frame extent is its stack use; without it ePass falls back on 108 of the 120 big programs.
  The repository has no such option; it replaces it with an analysis (release builds compile 150 of 150, debug builds 102 of 150 with the default pipeline, `../../repair/results/repository_tree.md`); the case study was not repeated on it, and the scripts pass no lifter option by default. The option is checked against the verifier's stack depth in `results/trustframe_check.md`
  (280 equal, 8 over-estimated, none under-estimated, for the 288 functions of 8 objects), which is evidence, not a proof. `scripts/check-trustframe.sh` needs a build that still has the option.
* The search drivers of these runs were extended for this study (multi-subprogram search, function type information in the repair driver, function-qualified directives); these changes are not in the repository.
* **Debug builds are not repaired**: with `trustframe`, 48 of the 60 big debug programs still fall back (`combined stack of a call chain could exceed 512 bytes`), 12 compile (`results/table_repair.md`).
* **Run time.** The repaired `sys_execve` runs about 12 % slower (median of 7 alternating runs, `e50de2f` clang 18, 6.12.120), other programs 0 to 13 %; one kernel, one object, a VM on a shared host. The `rand` idiom (xor with `bpf_get_prandom_u32`
  twice) was used in 108 of the 180 searches because no frame room was left for the stack idiom, and adds a helper call per executed site; a cheaper idiom should remove most of it (not tried).
* **Behaviour comparison.** Compared: the normalised event stream of a fixed workload (execve, execveat with directory and file descriptors, 32-bit exec). Masked: the loader's comm, bit 0x40 of the record flags (a non-sleepable program reading a
  non-resident user page: racy), the garbage environment of native `execveat` events (`tracexec` reads envp from the wrong register there; identical in original and repaired), and, across VMs, mount ids and inode numbers.
  "Identical" means on that workload only. The event-dump loader (`ytrun`) is not included: its event structure layouts mirror `tracexec`'s `interface.h`. `scripts/mk_behaviour.py` and `scripts/cmp_events.py` compare dumps made with a loader that you write against that header.
* The 6.6.66 kernel (and 6.6.63, 6.6.70) were built with the main kernels' configuration recipe, `HOSTCFLAGS=-Wno-error=...` and `KCFLAGS=-Wno-error` (new clang 21 diagnostics fatal in old trees; sources untouched). The verifier's stack depth of a failed
  verification is partial and under-reports; it is not used as a fact.
* The compilers are Ubuntu clang 17.0.6 to 21.1.8; the incident's CI used clang 18.1.3. Search wall times were measured on shared guests: use the load counts (70 to 92 per program) rather than seconds.
* `table_repro.md` rests on GitHub API data, the stable change logs and the `tracexec` repository history; the author's blog text was read only through a summariser, so only numbers from the primary sources are used.
* With the landed core's frame analysis, eight `tracexec` release programs that load without ePass (924,000 to 928,000 instructions) exceed the limit with ePass's output; that comes from the landing's measurements and is not reproduced by these scripts.
