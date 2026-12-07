# Guard certificates, controls and the newer verifier as analyser (6.12.120 and 6.6.163)

Protocol (see the README): for every repair that inserted a guard, the benign variant (trap block `r0 = 0; exit`) and a poisoned
variant (`--poison`: a load through a constant null address at the head of every trap block) are built. A newer verifier (vanilla
7.2.8, the analyser) is given the poisoned variant: if it accepts, the trap is unreachable on every path, so the guard never fires
and the benign variant behaves like the original. The benign variant is loaded on the old kernel (6.12.120 or 6.6.163), which
accepts it because the guard supplies the fact it could not derive; the poisoned variant is rejected there. Counts are repair
instances (one per compiler configuration x object x program). Loop, proof transfer (a second loop that also gets the ranges the
analyser holds at the failing instruction) and certificates are run with `scripts/pipeline.sh`; the tables below come from
`scripts/cert_report.py` and `scripts/make_cert_md.py`.

This file holds the repository tree's results; it replaces the tables of the merged tree (the numbers that changed are in section 1 and `../../results/repository_tree.md`). The certificate lists are made by `scripts/mk_certlist.py` from every loaded repair of the loop runs (compiler matrix, BPFix, original programs, version-induced corpus, proof transfer), the tables by `scripts/cert_report.py` and `scripts/make_cert_md.py`.

## 1. Headline

* **6.12.120: all 60 of the 60 guard repairs of the version-induced corpus (52 of 52), the original programs the analyser can judge (6 of 6) and the syncookie test (2 of 2) are certified; 6.6.163: 71 of 71 (+ 2 repairs the driver reports as narrowing, which the analyser also proves dead).** Same 60 repairs, same directives on 6.12.120 as before; on 6.6.163 nine guard repairs are new (the loop now applies directives inside subprograms there: `../../loop/results/directive_scope_before_after.md`; before, 64 of 64).
* **Not certified (refused): 0.** Every guard for which the analyser accepts the original program has an accepted poisoned variant.
* **Not testable: where 7.2.8 itself rejects the original there is no analyser verdict.** Compiler matrix: 6 of 17 guards certified (five are the `bcc cpufreq do_sample` repairs of cluster K19, which `divmod_range` also repairs; the sixth is the `test_tcp_custom_syncookie` build), 11 not testable; BPFix: 0 of 15 (7.2.8 rejects all 15 original programs); original programs not in the analyser-checked list: 2 (`maskings1_full`). 30 + 8 + 4 repairs of the same runs are reported as narrowing and are not guards.
* The two refused certificates of the earlier tree (the two `test_tcp_custom_syncookie` builds, a guard in the hash function) are certified: poisoned variant accepted with 29,258 and 29,264 instructions processed, headroom 0, controls (i) and (ii) rejected (section 2).
* Controls: (i) bound forced to 0: poisoned variant rejected by 7.2.8 for every certified bounded guard (6.12.120: 48 version-induced, 6 original programs, 2 syncookie, 6 compiler matrix; 6.6.163: 52 version-induced, 14 original programs); (ii) bound tightened just past what 7.2.8 proves: rejected for all of them (the same counts); (iii) non-null guard on a lookup that can return NULL: refused 1 of 1; (iv) loop-counter narrowing: refused 1 of 1; a guard tightened by one is observed firing (43 of 400 runs) and refused. No control was accepted (section 4).
* The 7.2.8 analyser certifies the guards only; it says nothing about the rest of the output (that is what the differential tests are for: `../../loop/results/directive_scope_before_after.md`).

Repairs are counted as list entries (one per compiler configuration x object x program for the matrix; one per object build for the corpus lists), rows of the same program in two sets are counted in both.

| kernel | program set | repairs loaded | with a guard | **certified** (poisoned variant accepted by 7.2.8) | not certified (analyser accepts the original, refuses the poisoned variant) | not testable (7.2.8 rejects the original) | benign loads on the old kernel | old kernel rejects poisoned | poison = benign + poison pair | original byte-identical on both (`fp_exact`) | benign bytes equal (7.2.8 compile vs old-kernel compile) | narrowing (not a guard) | no check (benign loads on old kernel) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 6.12.120 | version-induced corpus: real and synthetic programs | 76 | 52 | **52 of 52** | 0 | 0 | 52 of 52 | 52 of 52 | 52 of 52 | 52 of 52 | 52 of 52 | 0 | 24 of 24 |
| 6.12.120 | original evaluation programs (36 object files) | 16 | 8 | **6 of 8** | 0 | 2 | 8 of 8 | 8 of 8 | 8 of 8 | 8 of 8 | 8 of 8 | 4 | 4 of 4 |
| 6.12.120 | new guard `test_tcp_custom_syncookie` (clang-21 -Oz) | 2 | 2 | **2 of 2** | 0 | 0 | 2 of 2 | 2 of 2 | 2 of 2 | 2 of 2 | 2 of 2 | 0 | 0 of 0 |
| 6.12.120 | compiler matrix, loop repairs | 49 | 17 | **6 of 17** | 0 | 11 | 17 of 17 | 17 of 17 | 17 of 17 | 17 of 17 | 17 of 17 | 30 | 0 of 2 |
| 6.12.120 | BPFix cases, loop repairs | 32 | 15 | **0 of 15** | 0 | 15 | 15 of 15 | 15 of 15 | 15 of 15 | 15 of 15 | 15 of 15 | 8 | 0 of 9 |
| 6.6.163 | version-induced corpus: real and synthetic programs | 108 | 57 | **57 of 57** | 0 | 0 | 57 of 57 | 57 of 57 | 57 of 57 | 57 of 57 | 57 of 57 | 2 | 49 of 49 |
| 6.6.163 | original evaluation programs (36 object files) | 20 | 16 | **14 of 16** | 0 | 2 | 16 of 16 | 16 of 16 | 16 of 16 | 16 of 16 | 16 of 16 | 4 | 0 of 0 |


* 6.12.120, all sets together, distinct by relocated bytecode and directive: 138 repairs, 69 guards (42 certified, 0 refused, 27 not testable), 37 narrowings (0 of them accepted by the analyser in the poisoned variant, 37 not testable), 32 without a check.
* 6.6.163, all sets together, distinct by relocated bytecode and directive: 106 repairs, 52 guards (50 certified, 0 refused, 2 not testable), 5 narrowings (2 of them accepted by the analyser in the poisoned variant, 3 not testable), 49 without a check.

* differential test (6.12.120: original on 7.2.8 vs repaired on 7.2.8 vs repaired on the old kernel; 6 inputs, return value and output hash; every listed repair, with and without a check, repairs in two sets counted twice): {'not testable': 104, 'EQUAL': 81}
* differential test (6.6.163: original on 7.2.8 vs repaired on 7.2.8 vs repaired on the old kernel; 6 inputs, return value and output hash; every listed repair, with and without a check, repairs in two sets counted twice): {'EQUAL': 99, 'not testable': 43}

Columns: "original byte-identical" = the relocated original is the same bytecode on 7.2.8 and on the old kernel; "benign bytes equal" = the benign program compiled on the analyser guest and on the old-kernel guest is the same bytecode with map file descriptors and kfunc ids masked (the certified poisoned program is then the benign one plus the poison pair); "poison = benign + poison pair" = instruction-by-instruction comparison with jump targets mapped. "Narrowing" = the driver reports the check as one that can cut valid executions (`loop_counter`, a size clamp with a lower bound, or a guard in a function entered through several call paths whose bound comes from the failing path); such a repair is not a guard and the protocol does not apply to it. The "no check" repairs are repairs by the default pipeline or `remat` alone (no trap block, nothing to certify); all load on the old kernel.

## 2. The refused certificate of the earlier tree and its cause

The merged tree refused this certificate before the directive-scope fix. Program: `test_tcp_custom_syncookie` (`tcp_custom_syncookie`, tc, 1,395 instructions with 3 bpf-to-bpf calls), compiler matrix build
c21-Oz and the build of the 7.2.8 corpus. The loop repaired it on 6.12.120 with
`clamp(size:316:1:15:0;size:331:1:15:0;ptr:332:0:6)`. 7.2.8 accepts the original (27,457 instructions processed) but rejected the
poisoned variant (`R0 invalid mem access 'scalar'` after 675 instructions on a path forced into a trap), although the benign
variant loaded everywhere and the differential test of the benign variant was equal on its five packets (none reaches the hash
function). Each directive alone on 7.2.8: `size:316` rejected, `size:331` rejected, `ptr:332` accepted. The output of `size:316`
alone contained two guards: one in the main function, as intended, and one inside `siphash_2u64`; `size:331` likewise, with the
compared register holding the constant 32 (always above the bound 15), so the benign variant left the hash through the trap on
every execution. Cause: a repair directive names an instruction by its index in the whole program, but each function is compiled
with function-local numbering and `clamp`/`remat` applied the index in every function. The poison certificate caught what the
differential test did not. Fixed (a directive now applies once, in the function that owns the index); both builds are certified
after the fix.

The repository tree applies a directive once, in the function that owns the index. With it both builds are certified (the Q build of the compiler matrix and the build of the 7.2.8 corpus: `controls_syncookie_subguards.txt` shows each directive alone and in pairs on 7.2.8: every poisoned variant is accepted, 29,220 to 29,293 instructions processed), headroom 0, the original byte-identical on both kernels.

## 3. Guards that no longer exist in the repository tree (default pipeline alone), and the old kernel

The version-induced list had four `clamp(const:24:1:0)` guard repairs per kernel (`eptp libbpf_bootstrap prog` and `lbb bootstrap
handle_exec` at gcc-O2 and gcc-Os). The repository tree repairs them by the default pipeline alone (the `edge_eq` rule rewrites the
null check `if p == rB` with `rB` known to be 0), with 60 instead of 66 instructions. They are repairs without a trap block, so the
poison protocol has nothing to say about them; the rule's correctness is an argument (the rewritten compare is exact when `rB` is
known to be 0 on that edge), not a certificate. Their test-run comparison is "not testable" (no `BPF_PROG_TEST_RUN` for the type).
All no-guard repairs on 6.12.120 (24 of the version-induced list, 4 of the original programs) and on 6.6.163 (49) load on the old
kernel and on 7.2.8.

| kernel | object (config) : program | earlier directive | now | original accepted by 7.2.8 | benign loads on 7.2.8 | benign loads on old kernel |
|---|---|---|---|---|---|---|
| 6.12 | gcc-O2/eptp__libbpf_bootstrap.bpf.o:prog | `clamp(const:24:1:0)` | pipeline alone | yes | yes | yes |
| 6.12 | gcc-O2/lbb__bootstrap.bpf.o:handle_exec | `clamp(const:24:1:0)` | pipeline alone | yes | yes | yes |
| 6.12 | gcc-Os/eptp__libbpf_bootstrap.bpf.o:prog | `clamp(const:24:1:0)` | pipeline alone | yes | yes | yes |
| 6.12 | gcc-Os/lbb__bootstrap.bpf.o:handle_exec | `clamp(const:24:1:0)` | pipeline alone | yes | yes | yes |
| 6.6 | gcc-O2/eptp__libbpf_bootstrap.bpf.o:prog | `clamp(const:24:1:0)` | pipeline alone | yes | yes | yes |
| 6.6 | gcc-O2/lbb__bootstrap.bpf.o:handle_exec | `clamp(const:24:1:0)` | pipeline alone | yes | yes | yes |
| 6.6 | gcc-Os/eptp__libbpf_bootstrap.bpf.o:prog | `clamp(const:24:1:0)` | pipeline alone | yes | yes | yes |
| 6.6 | gcc-Os/lbb__bootstrap.bpf.o:handle_exec | `clamp(const:24:1:0)` | pipeline alone | yes | yes | yes |

## 4. Controls

| kernel | set | bounded guard repairs (ptr/size bounds) | certified | (i) bound forced to 0: poisoned variant rejected by 7.2.8 | (ii) bound tightened by headroom+1: rejected | headroom K (distribution: K -> programs) |
|---|---|---|---|---|---|---|
| 6.12.120 | version-induced | 48 | 48 | 48 of 48 | 48 of 48 | {'0': 43, '623': 5} |
| 6.12.120 | original programs | 8 | 6 | 6 of 6 | 6 of 6 | {'0': 6} |
| 6.12.120 | syncookie | 2 | 2 | 2 of 2 | 2 of 2 | {'0': 2} |
| 6.12.120 | matrix | 17 | 6 | 6 of 6 | 6 of 6 | {'0': 1, '623': 5} |
| 6.12.120 | bpfix | 8 | 0 | 0 of 0 | 0 of 0 | {} |
| 6.6.163 | version-induced | 52 | 52 | 52 of 52 | 52 of 52 | {'0': 43, '3': 1, '16': 6, '78': 2} |
| 6.6.163 | original programs | 16 | 14 | 14 of 14 | 14 of 14 | {'0': 14} |

"Headroom K" is the largest tightening of the bounds that 7.2.8 still certifies; with K+1 the poisoned variant is rejected. K = 0 means the log-derived bound is exactly what 7.2.8 proves; the ten `bcc cpufreq`-shaped repairs on 6.12.120 (five in the version-induced list, five K19 repairs of the matrix) have headroom 623 (bound 723, 7.2.8 proves 100); on 6.6.163 six `bcc ksnoop` repairs have headroom 16 and two `bcc tcptop` repairs 78.

Named controls (`scripts/controls.sh`; raw output `controls_*.txt` in this directory):

* (iii) non-null guard on a nullable lookup (`readmap`, `clamp(nonnull:6:0)`; a hash-map lookup without a NULL check; both kernels
  reject the original with `R0 invalid mem access 'map_value_or_null'`): the benign variant loads on 7.2.8 and on 6.12.120; the
  poisoned variant is rejected on both (the trap is reachable), so it is not certified. 1 of 1 refused.
* (iv) loop-counter narrowing (`loop1`, `loop_counter(20833)`; both kernels reject the original with `BPF program is too large.
  Processed 1000001 insn`): benign loads on both, poisoned rejected on both. 1 of 1 refused.
* a guard that really fires (`mask`, `t = ktime % 10`, 400 test runs, trap returns 7): the exact guard `clamp(size:15:1:39:0;ptr:16:0:36)`
  returns 0 on all 400 runs (as the original on 7.2.8) and 7.2.8 accepts its poisoned variant; the same guard tightened by one
  returns 7 on 43 of 400 runs (it depends on the random `ktime`) and 7.2.8 rejects its poisoned variant.
* `maskings1_full`, guard 1023 against 1022: does not discriminate (7.2.8 itself rejects the original, `R4 max value is outside of
  the allowed memory range`; both benign variants load everywhere, both poisoned variants are rejected).
* `verifier_array_access` x4 (`clamp(nonnull:...)` on constant-key array lookups): certified (the poison is proved dead); control
  (i) does not apply (no bound).

## 5. Per-kernel tables (guard repairs grouped by set, object, program and directive)

### Guard repairs on 6.12.120 (analyser 7.2.8), grouped by (set, object, program, directive)

| set | object : program (x instances) | guard directive (popt) | certified | headroom K | same bytes | poison on old kernel | difftest |
|---|---|---|---|---|---|---|---|
| version-induced | bcc__cpufreq.bpf.o:do_sample (x4) | `clamp(size:31:1:723:0)` | yes | 623 | yes | rejected | not testable |
| version-induced | bcc__cpufreq.bpf.o:do_sample (x1) | `clamp(size:32:0:723:0)` | yes | 623 | yes | rejected | not testable |
| version-induced | epbt__mask.bpf.o:prog (x1) | `clamp(size:13:1:39:0;ptr:14:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mask.bpf.o:prog (x1) | `clamp(size:13:1:39:0;ptr:16:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mask.bpf.o:prog (x5) | `clamp(size:15:1:39:0;ptr:16:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mask.bpf.o:prog (x1) | `clamp(size:21:1:39:0;ptr:24:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mask.bpf.o:prog (x3) | `clamp(size:25:1:39:0;ptr:26:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mask.bpf.o:prog (x1) | `clamp(size:9:1:39:0;ptr:10:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mem2.bpf.o:prog (x1) | `clamp(size:21:1:72:0)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mem2.bpf.o:prog (x1) | `clamp(size:22:1:72:0)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mem2.bpf.o:prog (x1) | `clamp(size:32:1:72:0)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__msan.bpf.o:prog (x4) | `clamp(size:8:1:28:12)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__msan.bpf.o:prog (x1) | `clamp(size:9:1:28:12)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__test_spill.bpf.o:prog (x1) | `clamp(size:15:1:32:8)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__test_spill.bpf.o:prog (x2) | `clamp(size:18:1:32:8)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__test_spill.bpf.o:prog (x1) | `clamp(size:22:1:32:8)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__test_spill.bpf.o:prog (x1) | `clamp(size:28:1:32:8)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__uninit1.bpf.o:prog (x1) | `clamp(size:7:1:28:12)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__uninit1.bpf.o:prog (x4) | `clamp(size:9:1:28:12)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mask.bpf.o:prog (x6) | `clamp(size:13:1:399:0;ptr:14:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mask.bpf.o:prog (x1) | `clamp(size:13:1:399:0;ptr:16:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mask.bpf.o:prog (x1) | `clamp(size:38:1:399:0;ptr:41:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mask.bpf.o:prog (x1) | `clamp(size:50:1:399:0;ptr:51:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mask.bpf.o:prog (x1) | `clamp(size:9:1:399:0;ptr:10:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mem2.bpf.o:prog (x1) | `clamp(size:21:1:72:0)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mem2.bpf.o:prog (x1) | `clamp(size:22:1:72:0)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mem2.bpf.o:prog (x1) | `clamp(size:32:1:72:0)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | st__verifier_array_access.bpf.o:a_pcpu_array_with_a_constant_no_nullness (x1) | `clamp(nonnull:6:0)` | yes | - | yes | rejected | EQUAL 5/5 |
| version-induced | st__verifier_array_access.bpf.o:an_array_with_a_32bit_constant_0_no_nullness (x1) | `clamp(nonnull:6:0)` | yes | - | yes | rejected | EQUAL 5/5 |
| version-induced | st__verifier_array_access.bpf.o:an_array_with_a_constant_no_nullness (x1) | `clamp(nonnull:6:0)` | yes | - | yes | rejected | EQUAL 5/5 |
| version-induced | st__verifier_array_access.bpf.o:multiple_array_with_a_constant_no_nullness (x1) | `clamp(nonnull:8:0;nonnull:14:0)` | yes | - | yes | rejected | EQUAL 5/5 |
| original programs | bpftests__mask.v3.o:prog (x1) | `clamp(size:25:1:39:0;ptr:26:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| original programs | bpftests__mask.v4.o:prog (x1) | `clamp(size:15:1:39:0;ptr:16:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| original programs | evaluation__masking_mask.v3.o:prog (x1) | `clamp(size:25:1:39:0;ptr:26:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| original programs | evaluation__masking_mask.v4.o:prog (x1) | `clamp(size:15:1:39:0;ptr:16:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| original programs | progs__mask.v3.o:prog (x1) | `clamp(size:13:1:399:0;ptr:14:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| original programs | progs__mask.v4.o:prog (x1) | `clamp(size:13:1:399:0;ptr:14:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| original programs | harness__maskings1_full.v3.o:prog (x1) | `clamp(ptr:39:0:1023)` | not testable | - | yes | rejected | not testable |
| original programs | harness__maskings1_full.v4.o:prog (x1) | `clamp(ptr:38:0:1023)` | not testable | - | yes | rejected | not testable |
| syncookie | st__test_tcp_custom_syncookie.bpf.o:tcp_custom_syncookie (x1) | `clamp(size:316:1:15:0;size:331:1:15:0;ptr:332:0:6)` | yes | 0 | yes | rejected | EQUAL 5/5 |
| syncookie | st__test_tcp_custom_syncookie.bpf.o:tcp_custom_syncookie (x1) | `clamp(size:318:1:15:0;size:333:1:15:0;ptr:334:0:6)` | yes | 0 | yes | rejected | EQUAL 5/5 |
| matrix | bcc__cpufreq.bpf.o:do_sample (x4) | `clamp(size:31:1:723:0)` | yes | 623 | yes | rejected | not testable |
| matrix | bcc__cpufreq.bpf.o:do_sample (x1) | `clamp(size:32:0:723:0)` | yes | 623 | yes | rejected | not testable |
| matrix | st__test_tcp_custom_syncookie.bpf.o:tcp_custom_syncookie (x1) | `clamp(size:316:1:15:0;size:331:1:15:0;ptr:332:0:6)` | yes | 0 | yes | rejected | EQUAL 5/5 |
| matrix | bcc__softirqs.bpf.o:softirq_exit (x1) | `clamp(size:89:0:959:0)` | not testable | - | yes | rejected | not testable |
| matrix | bcc__softirqs.bpf.o:softirq_exit_btf (x1) | `clamp(size:89:0:959:0)` | not testable | - | yes | rejected | not testable |
| matrix | st__test_tc_dtime.bpf.o:ingress_fwdns_prio100 (x1) | `clamp(ptr:388:0:280;ptr:390:0:280)` | not testable | - | yes | rejected | not testable |
| matrix | st__test_tc_dtime.bpf.o:ingress_host (x1) | `clamp(ptr:388:0:560;ptr:390:0:560;ptr:418:0:280;ptr:420:0:280)` | not testable | - | yes | rejected | not testable |
| matrix | st__test_tc_dtime.bpf.o:egress_fwdns_prio100 (x1) | `clamp(ptr:391:0:560;ptr:393:0:560;ptr:421:0:280;ptr:423:0:280)` | not testable | - | yes | rejected | not testable |
| matrix | st__test_tc_dtime.bpf.o:ingress_host (x1) | `clamp(size:109:1:563:0;ptr:110:0:556;ptr:112:0:560;size:135:1:563:0;ptr:136:0:276;ptr:138:0:560)` | not testable | - | yes | rejected | not testable |
| matrix | st__test_tc_dtime.bpf.o:ingress_fwdns_prio100 (x1) | `clamp(size:110:1:563:0;ptr:111:0:556;ptr:113:0:560)` | not testable | - | yes | rejected | not testable |
| matrix | st__test_tc_dtime.bpf.o:egress_fwdns_prio100 (x1) | `clamp(size:112:1:563:0;ptr:113:0:556;ptr:115:0:560;size:138:1:563:0;ptr:139:0:276;ptr:141:0:560)` | not testable | - | yes | rejected | not testable |
| matrix | st__test_tc_dtime.bpf.o:ingress_fwdns_prio100 (x1) | `clamp(size:27:1:563:0;ptr:28:0:556;ptr:30:0:560)` | not testable | - | yes | rejected | not testable |
| matrix | st__test_tc_dtime.bpf.o:ingress_host (x1) | `clamp(size:32:0:563:0;ptr:33:0:540;ptr:35:0:560;size:45:0:563:0;ptr:46:0:260;ptr:48:0:560)` | not testable | - | yes | rejected | not testable |
| matrix | st__test_tc_dtime.bpf.o:egress_fwdns_prio100 (x1) | `clamp(size:45:0:563:0;ptr:46:0:548;ptr:48:0:560;size:31:0:563:0;ptr:32:0:268;ptr:34:0:560)` | not testable | - | yes | rejected | not testable |
| bpfix | github-aya-rs-aya-1062.o:prog (x1) | `clamp(size:6:1:64:0)` | not testable | - | yes | rejected | not testable |
| bpfix | github-aya-rs-aya-863.o:prog (x1) | `clamp(size:21:4:64:0)` | not testable | - | yes | rejected | not testable |
| bpfix | github-cilium-cilium-36936.o:prog (x1) | `clamp(nonnull:7:0)` | not testable | - | yes | rejected | not testable |
| bpfix | github-cilium-cilium-37478.o:prog (x1) | `clamp(nonnull:7:0)` | not testable | - | yes | rejected | not testable |
| bpfix | github-commit-bcc-0ae562c8862f.o:prog (x1) | `clamp(size:25:1:519:0;ptr:26:0:512)` | not testable | - | yes | rejected | not testable |
| bpfix | github-commit-bcc-0cfd665b49d8.o:prog (x1) | `clamp(size:10:1:32:0)` | not testable | - | yes | rejected | not testable |
| bpfix | github-commit-cilium-46024c6c4a30.o:prog (x1) | `clamp(nonnull:12:0)` | not testable | - | yes | rejected | not testable |
| bpfix | github-commit-cilium-f51f4dfac542.o:prog (x1) | `clamp(nonnull:8:0)` | not testable | - | yes | rejected | not testable |
| bpfix | github-iovisor-bcc-10.o:prog (x1) | `clamp(nonnull:7:0)` | not testable | - | yes | rejected | not testable |
| bpfix | kernel-selftest-iters-iter-err-too-permissive2-raw-tp-177534f5.o:iter_err_too_permissive2 (x1) | `clamp(nonnull:33:0)` | not testable | - | yes | rejected | not testable |
| bpfix | kernel-selftest-iters-iter-err-too-permissive3-raw-tp-969d109d.o:iter_err_too_permissive3 (x1) | `clamp(nonnull:28:0)` | not testable | - | yes | rejected | not testable |
| bpfix | stackoverflow-72074115.o:cubic_root_probe (x1) | `clamp(ptr:7:0:63)` | not testable | - | yes | rejected | not testable |
| bpfix | stackoverflow-78196801.o:tc_ingress (x1) | `clamp(ptr:13:0:19)` | not testable | - | yes | rejected | not testable |
| bpfix | stackoverflow-78208591.o:tc_ingress (x1) | `clamp(ptr:13:0:19)` | not testable | - | yes | rejected | not testable |
| bpfix | stackoverflow-78236856.o:hello (x1) | `remat(16:0),clamp(ptr:16:0:16)` | not testable | - | yes | rejected | not testable |

### Guard repairs on 6.6.163 (analyser 7.2.8), grouped by (set, object, program, directive)

| set | object : program (x instances) | guard directive (popt) | certified | headroom K | same bytes | poison on old kernel | difftest |
|---|---|---|---|---|---|---|---|
| version-induced | bcc__ksnoop.bpf.o:kprobe_return (x1) | `clamp(ptr:78:0:136)` | yes | 16 | yes | rejected | not testable |
| version-induced | bcc__ksnoop.bpf.o:kprobe_return (x3) | `clamp(ptr:79:0:136)` | yes | 16 | yes | rejected | not testable |
| version-induced | bcc__ksnoop.bpf.o:kprobe_return (x2) | `clamp(size:75:1:143:0;ptr:78:0:136)` | yes | 16 | yes | rejected | not testable |
| version-induced | bcc__tcptop.bpf.o:tcp_sendmsg (x1) | `clamp(size:63:1:80:0;size:73:1:80:0)` | yes | 78 | yes | rejected | not testable |
| version-induced | bcc__tcptop.bpf.o:tcp_cleanup_rbuf (x1) | `clamp(size:64:1:80:0;size:74:1:80:0)` | yes | 78 | yes | rejected | not testable |
| version-induced | epbt__mask.bpf.o:prog (x1) | `clamp(size:13:1:39:0;ptr:14:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mask.bpf.o:prog (x1) | `clamp(size:13:1:39:0;ptr:16:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mask.bpf.o:prog (x5) | `clamp(size:15:1:39:0;ptr:16:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mask.bpf.o:prog (x1) | `clamp(size:21:1:39:0;ptr:24:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mask.bpf.o:prog (x3) | `clamp(size:25:1:39:0;ptr:26:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mask.bpf.o:prog (x1) | `clamp(size:9:1:39:0;ptr:10:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mem2.bpf.o:prog (x1) | `clamp(size:21:1:72:0)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mem2.bpf.o:prog (x1) | `clamp(size:22:1:72:0)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__mem2.bpf.o:prog (x1) | `clamp(size:32:1:72:0)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__msan.bpf.o:prog (x4) | `clamp(size:8:1:28:12)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__msan.bpf.o:prog (x1) | `clamp(size:9:1:28:12)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__test_spill.bpf.o:prog (x1) | `clamp(size:15:1:32:8)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__test_spill.bpf.o:prog (x2) | `clamp(size:18:1:32:8)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__test_spill.bpf.o:prog (x1) | `clamp(size:22:1:32:8)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__test_spill.bpf.o:prog (x1) | `clamp(size:28:1:32:8)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__uninit1.bpf.o:prog (x1) | `clamp(size:7:1:28:12)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | epbt__uninit1.bpf.o:prog (x4) | `clamp(size:9:1:28:12)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mask.bpf.o:prog (x6) | `clamp(size:13:1:399:0;ptr:14:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mask.bpf.o:prog (x1) | `clamp(size:13:1:399:0;ptr:16:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mask.bpf.o:prog (x1) | `clamp(size:38:1:399:0;ptr:41:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mask.bpf.o:prog (x1) | `clamp(size:50:1:399:0;ptr:51:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mask.bpf.o:prog (x1) | `clamp(size:9:1:399:0;ptr:10:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mem2.bpf.o:prog (x1) | `clamp(size:21:1:72:0)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mem2.bpf.o:prog (x1) | `clamp(size:22:1:72:0)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | eptp__mem2.bpf.o:prog (x1) | `clamp(size:32:1:72:0)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| version-induced | st__verifier_array_access.bpf.o:a_pcpu_array_with_a_constant_no_nullness (x1) | `clamp(nonnull:6:0)` | yes | - | yes | rejected | EQUAL 5/5 |
| version-induced | st__verifier_array_access.bpf.o:an_array_with_a_32bit_constant_0_no_nullness (x1) | `clamp(nonnull:6:0)` | yes | - | yes | rejected | EQUAL 5/5 |
| version-induced | st__verifier_array_access.bpf.o:an_array_with_a_constant_no_nullness (x1) | `clamp(nonnull:6:0)` | yes | - | yes | rejected | EQUAL 5/5 |
| version-induced | st__verifier_array_access.bpf.o:multiple_array_with_a_constant_no_nullness (x1) | `clamp(nonnull:8:0;nonnull:14:0)` | yes | - | yes | rejected | EQUAL 5/5 |
| version-induced | st__verifier_bounds.bpf.o:or_scalar_fork_allows_inbounds (x1) | `clamp(ptr:14:0:7)` | yes | 3 | yes | rejected | EQUAL 5/5 |
| version-induced | st__verifier_global_subprogs.bpf.o:arg_tag_nonnull_ptr_good (x1) | `clamp(nonnull:7:0;nonnull:8:0)` | yes | - | yes | rejected | not testable |
| original programs | bpftests__mask.v3.o:prog (x1) | `clamp(size:25:1:39:0;ptr:26:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| original programs | bpftests__mask.v4.o:prog (x1) | `clamp(size:15:1:39:0;ptr:16:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| original programs | evaluation__masking_map_val_accepted.v3.o:handle_tracepoint (x1) | `remat(61:0),clamp(ptr:61:0:103)` | yes | 0 | yes | rejected | not testable |
| original programs | evaluation__masking_map_val_accepted.v4.o:handle_tracepoint (x1) | `remat(56:0),clamp(ptr:56:0:103)` | yes | 0 | yes | rejected | not testable |
| original programs | evaluation__masking_map_val_rejected.v3.o:handle_tracepoint (x1) | `remat(60:0),clamp(ptr:60:0:103)` | yes | 0 | yes | rejected | not testable |
| original programs | evaluation__masking_map_val_rejected.v4.o:handle_tracepoint (x1) | `remat(55:0),clamp(ptr:55:0:103)` | yes | 0 | yes | rejected | not testable |
| original programs | evaluation__masking_mask.v3.o:prog (x1) | `clamp(size:25:1:39:0;ptr:26:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| original programs | evaluation__masking_mask.v4.o:prog (x1) | `clamp(size:15:1:39:0;ptr:16:0:36)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| original programs | progs__mask.v3.o:prog (x1) | `clamp(size:13:1:399:0;ptr:14:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| original programs | progs__mask.v4.o:prog (x1) | `clamp(size:13:1:399:0;ptr:14:0:396)` | yes | 0 | yes | rejected | EQUAL 6/6 |
| original programs | rejected__map_val_accepted.v3.o:handle_tracepoint (x1) | `remat(61:0),clamp(ptr:61:0:103)` | yes | 0 | yes | rejected | not testable |
| original programs | rejected__map_val_accepted.v4.o:handle_tracepoint (x1) | `remat(56:0),clamp(ptr:56:0:103)` | yes | 0 | yes | rejected | not testable |
| original programs | rejected__map_val_rejected.v3.o:handle_tracepoint (x1) | `remat(60:0),clamp(ptr:60:0:103)` | yes | 0 | yes | rejected | not testable |
| original programs | rejected__map_val_rejected.v4.o:handle_tracepoint (x1) | `remat(55:0),clamp(ptr:55:0:103)` | yes | 0 | yes | rejected | not testable |
| original programs | harness__maskings1_full.v3.o:prog (x1) | `clamp(ptr:39:0:1023)` | not testable | - | yes | rejected | not testable |
| original programs | harness__maskings1_full.v4.o:prog (x1) | `clamp(ptr:38:0:1023)` | not testable | - | yes | rejected | not testable |

### Narrowing repairs (the driver reports a check that can cut valid executions; not a guard)

| kernel | set | object : program | directive | analyser accepts the original | poisoned variant accepted by 7.2.8 |
|---|---|---|---|---|---|
| 6.12.120 | original programs | custom__loop1.v3.o:prog | `loop_counter(20833)` | no | no |
| 6.12.120 | original programs | custom__loop1.v4.o:prog | `loop_counter(20833)` | no | no |
| 6.12.120 | original programs | harness__masking2_full.v3.o:handle_exit_read | `remat(39:0;39:1),clamp(narrow:39:0:1:4108)` | no | no |
| 6.12.120 | original programs | harness__masking2_full.v4.o:handle_exit_read | `remat(38:0;38:1),clamp(narrow:38:0:1:4108)` | no | no |
| 6.12.120 | matrix | st__test_parse_tcp_hdr_opt.bpf.o:xdp_ingress_v6 | `loop_counter(1445)` | no | no |
| 6.12.120 | matrix | st__test_tc_dtime.bpf.o:egress_fwdns_prio101 | `clamp(ptr:432:0:280;ptr:434:0:280;ptr:462:0:560;ptr:464:0:560)` | no | no |
| 6.12.120 | matrix | st__test_tc_dtime.bpf.o:egress_host | `clamp(ptr:431:0:560;ptr:433:0:560;ptr:461:0:280;ptr:463:0:280)` | no | no |
| 6.12.120 | matrix | st__test_tc_dtime.bpf.o:ingress_fwdns_prio101 | `clamp(ptr:476:0:280;ptr:478:0:280;ptr:506:0:560;ptr:508:0:560)` | no | no |
| 6.12.120 | matrix | st__pyperf600_nounroll.bpf.o:on_event | `loop_counter(21)` | no | no |
| 6.12.120 | matrix | st__pyperf600_nounroll.bpf.o:on_event | `loop_counter(11)` | no | no |
| 6.12.120 | matrix | epbt__loop2.bpf.o:prog | `loop_counter(612)` | no | no |
| 6.12.120 | matrix | eptp__loop2.bpf.o:prog | `loop_counter(612)` | no | no |
| 6.12.120 | matrix | st__bpf_iter_unix.bpf.o:dump_unix | `loop_counter(1184)` | no | no |
| 6.12.120 | matrix | st__setget_sockopt.bpf.o:skops_sockopt | `clamp(size:332:1:715:0;size:341:0:715:0;size:469:1:715:0;size:483:1:715:0;size:367:1:715:0;size:378:0:715:0;si` | no | no |
| 6.12.120 | matrix | st__strobemeta_bpf_loop.bpf.o:on_event | `loop_counter(7)` | no | no |
| 6.12.120 | matrix | st__test_seg6_loop.bpf.o:__add_egr_x | `clamp(size:111:3:56:1)` | no | no |
| 6.12.120 | matrix | st__test_tc_dtime.bpf.o:egress_fwdns_prio101 | `clamp(size:131:1:563:0;ptr:132:0:556;ptr:134:0:560;size:157:1:563:0;ptr:158:0:276;ptr:160:0:560)` | no | no |
| 6.12.120 | matrix | st__test_tc_dtime.bpf.o:egress_host | `clamp(size:130:1:563:0;ptr:131:0:556;ptr:133:0:560;size:156:1:563:0;ptr:157:0:276;ptr:159:0:560)` | no | no |
| 6.12.120 | matrix | st__test_tc_dtime.bpf.o:ingress_fwdns_prio101 | `clamp(size:161:1:563:0;ptr:162:0:556;ptr:164:0:560;size:187:1:563:0;ptr:188:0:276;ptr:190:0:560)` | no | no |
| 6.12.120 | matrix | epbt__loop2.bpf.o:prog | `loop_counter(612)` | no | no |
| 6.12.120 | matrix | eptp__loop2.bpf.o:prog | `loop_counter(612)` | no | no |
| 6.12.120 | matrix | st__bpf_iter_unix.bpf.o:dump_unix | `loop_counter(1250)` | no | no |
| 6.12.120 | matrix | st__setget_sockopt.bpf.o:skops_sockopt | `clamp(size:331:1:715:0;size:453:1:715:0;size:358:1:715:0;size:186:1:715:0)` | no | no |
| 6.12.120 | matrix | st__strncmp_bench.bpf.o:strncmp_no_helper | `loop_counter(400)` | no | no |
| 6.12.120 | matrix | st__strobemeta.bpf.o:on_event | `loop_counter(6)` | no | no |
| 6.12.120 | matrix | st__strobemeta_nounroll1.bpf.o:on_event | `loop_counter(9)` | no | no |
| 6.12.120 | matrix | st__strobemeta_nounroll2.bpf.o:on_event | `loop_counter(9)` | no | no |
| 6.12.120 | matrix | st__test_seg6_loop.bpf.o:__add_egr_x | `clamp(size:143:3:40:1)` | no | no |
| 6.12.120 | matrix | epbt__loop2.bpf.o:prog | `loop_counter(4166)` | no | no |
| 6.12.120 | matrix | eptp__loop2.bpf.o:prog | `loop_counter(4166)` | no | no |
| 6.12.120 | matrix | st__bpf_iter_unix.bpf.o:dump_unix | `clamp(size:13:4:56:0),loop_counter(2293)` | no | no |
| 6.12.120 | matrix | st__setget_sockopt.bpf.o:skops_sockopt | `clamp(size:312:1:715:0;size:431:1:715:0;size:340:1:715:0;size:173:1:715:0)` | no | no |
| 6.12.120 | matrix | xdptools__xdp-forward_xdp_forward.bpf.o:xdp_fwd_fib_direct | `loop_counter(87)` | no | no |
| 6.12.120 | matrix | xdptools__xdp-forward_xdp_forward.bpf.o:xdp_fwd_fib_full | `loop_counter(87)` | no | no |
| 6.12.120 | bpfix | github-aya-rs-aya-1207.o:prog | `clamp(size:5:3:32:1)` | no | no |
| 6.12.120 | bpfix | github-aya-rs-aya-1267.o:prog | `clamp(size:5:3:32:1)` | no | no |
| 6.12.120 | bpfix | github-iovisor-bcc-3269.o:prog | `clamp(size:17:3:1024:1)` | no | no |
| 6.12.120 | bpfix | stackoverflow-56872436.o:xdp_prog | `loop_counter(5208)` | no | no |
| 6.12.120 | bpfix | stackoverflow-72560675.o:trace_read_exit | `clamp(narrow:27:0:1:2048)` | no | no |
| 6.12.120 | bpfix | stackoverflow-77713434.o:syscall__probe_ret_read | `clamp(narrow:25:0:1:70)` | no | no |
| 6.12.120 | bpfix | stackoverflow-77762365.o:read_data_probe | `remat(42:0;42:1),clamp(narrow:42:0:1:4108)` | no | no |
| 6.12.120 | bpfix | stackoverflow-79095876.o:handle_write | `clamp(narrow:24:0:1:2016)` | no | no |
| 6.6.163 | version-induced | st__verifier_bounds.bpf.o:reg_equal_const | `clamp(size:12:3:8:1)` | yes | yes |
| 6.6.163 | version-induced | st__verifier_bounds.bpf.o:reg_not_equal_const | `clamp(size:14:3:8:1)` | yes | yes |
| 6.6.163 | original programs | custom__loop1.v3.o:prog | `loop_counter(20833)` | no | no |
| 6.6.163 | original programs | custom__loop1.v4.o:prog | `loop_counter(20833)` | no | no |
| 6.6.163 | original programs | harness__masking2_full.v3.o:handle_exit_read | `remat(39:0;39:1),clamp(narrow:39:0:1:4108)` | no | no |
| 6.6.163 | original programs | harness__masking2_full.v4.o:handle_exit_read | `remat(38:0;38:1),clamp(narrow:38:0:1:4108)` | no | no |

