# Guard certificates, controls and the newer verifier as analyser (6.12.120 and 6.6.163)

Protocol (see the README): for every repair that inserted a guard, the benign variant (trap block `r0 = 0; exit`) and a poisoned
variant (`--poison`: a load through a constant null address at the head of every trap block) are built. A newer verifier (vanilla
7.2.8, the analyser) is given the poisoned variant: if it accepts, the trap is unreachable on every path, so the guard never fires
and the benign variant behaves like the original. The benign variant is loaded on the old kernel (6.12.120 or 6.6.163), which
accepts it because the guard supplies the fact it could not derive; the poisoned variant is rejected there. Counts are repair
instances (one per compiler configuration x object x program). Loop, proof transfer (a second loop that also gets the ranges the
analyser holds at the failing instruction) and certificates are run with `scripts/pipeline.sh`; the tables below come from
`scripts/cert_report.py` and `scripts/make_cert_md.py`.

## 1. Headline (after the directive-scope fix)

* **6.12.120: 60 of 60 guard repairs certified; 6.6.163: 64 of 64.** Before the directive-scope fix (see
  `../../loop/results/directive_scope_before_after.md`) the 6.12.120 count was 58 of 60: the two refusals were the
  `test_tcp_custom_syncookie` guard of two object builds, in which a guard had also been placed in a hash function (section 2).
  After the fix both builds are certified (poisoned variant accepted with 29,258 and 29,264 instructions processed, headroom 0,
  controls (i) and (ii) rejected). The 58 single-function guards are unchanged by byte identity.
* The tables of this file were generated before the fix; the two syncookie rows are the "0 of 2" row below and are certified after
  the fix.
* Controls: (i) bound forced to 0: poisoned variant rejected by 7.2.8 for 48 of 48 (version-induced, 6.12), 6 of 6 (original
  programs, 6.12), 46 of 46 (version-induced, 6.6), 14 of 14 (original programs, 6.6); (ii) bound tightened just past what 7.2.8
  proves: rejected 48 of 48, 6 of 6, 46 of 46, 14 of 14; (iii) non-null guard on a lookup that can return NULL: refused 1 of 1;
  (iv) loop-counter narrowing: refused 1 of 1. No control was accepted.
* Differential test (original on 7.2.8, repaired on 7.2.8, repaired on the old kernel; 6 inputs, return value and output hash; all
  repairs including those without a guard): 6.12: 74 equal, 14 not testable; 6.6: 93 equal, 20 not testable; no mismatch.
* The 7.2.8 analyser certifies the guards only; it says nothing about the rest of the output (that is what the differential tests
  are for). Where the analyser rejects the original program, there is no analyser verdict and the guard stays uncertified (20 of the
  21 class-3 guards of the compiler matrix; see `../../loop/results/directive_scope_before_after.md`).

| kernel | program set | repairs loaded | with a guard | **certified** (poisoned variant accepted by 7.2.8) | not certified | benign loads on the old kernel | old kernel rejects poisoned | poison = benign + poison pair | original byte-identical on both (`fp_exact`) | benign bytes equal (7.2.8 compile vs old-kernel compile) | no guard (benign loads on old kernel) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 6.12.120 | version-induced corpus: real and synthetic programs | 76 | 52 | **52 of 52** | 0 | 52 of 52 | 52 of 52 | 52 of 52 | 52 of 52 | 52 of 52 | 24 of 24 |
| 6.12.120 | original evaluation programs | 10 | 6 | **6 of 6** | 0 | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 6 of 6 | 4 of 4 |
| 6.12.120 | new guard `test_tcp_custom_syncookie` (clang-21 -Oz) | 2 | 2 | **0 of 2** | 2 | 2 of 2 | 2 of 2 | 2 of 2 | 2 of 2 | 2 of 2 | 0 of 0 |
| 6.6.163 | version-induced corpus: real and synthetic programs | 99 | 50 | **50 of 50** | 0 | 50 of 50 | 50 of 50 | 50 of 50 | 50 of 50 | 50 of 50 | 49 of 49 |
| 6.6.163 | original evaluation programs | 14 | 14 | **14 of 14** | 0 | 14 of 14 | 14 of 14 | 14 of 14 | 14 of 14 | 14 of 14 | 0 of 0 |
| **6.12.120 total** | | | **60** | **58 of 60** | **2** | | | | | | |
| **6.6.163 total** | | | **64** | **64 of 64** | **0** | | | | | | |

This table was generated before the directive-scope fix: after it the syncookie row is 2 of 2 certified and the 6.12.120 total is 60 of 60.

Columns: "original byte-identical" = the relocated original is the same bytecode on 7.2.8 and on the old kernel; "benign bytes
equal" = the benign program compiled on the analyser guest and on the old-kernel guest is the same bytecode with map file
descriptors and kfunc ids masked (the certified poisoned program is then the benign one plus the poison pair); "poison = benign +
poison pair" = instruction-by-instruction comparison with jump targets mapped. The "no guard" repairs are repairs by the default
pipeline or `remat` alone (no trap block, nothing to certify); all load on the old kernel and on 7.2.8.

## 2. The refused certificate and its cause

Program: `test_tcp_custom_syncookie` (`tcp_custom_syncookie`, tc, 1,395 instructions with 3 bpf-to-bpf calls), compiler matrix build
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

## 3. Guards that no longer exist in the merged tree (default pipeline alone), and the old kernel

The version-induced list had four `clamp(const:24:1:0)` guard repairs per kernel (`eptp libbpf_bootstrap prog` and `lbb bootstrap
handle_exec` at gcc-O2 and gcc-Os). The merged tree repairs them by the default pipeline alone (the `edge_eq` rule rewrites the
null check `if p == rB` with `rB` known to be 0), with 60 instead of 66 instructions. They are repairs without a trap block, so the
poison protocol has nothing to say about them; the rule's correctness is an argument (the rewritten compare is exact when `rB` is
known to be 0 on that edge), not a certificate. Their test-run comparison is "not testable" (no `BPF_PROG_TEST_RUN` for the type).
All no-guard repairs on 6.12.120 (24 of the version-induced list, 4 of the original programs) and on 6.6.163 (49) load on the old
kernel and on 7.2.8.

| kernel | object (config) : program | earlier directive | now | original accepted by 7.2.8 | benign (merged) loads on 7.2.8 | benign loads on old kernel |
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

| kernel | set | bounded guard repairs (ptr/size bounds) | (i) bound forced to 0: poisoned variant rejected by 7.2.8 | (ii) bound tightened by headroom+1: rejected | headroom K (distribution: K -> programs) |
|---|---|---|---|---|---|
| 6.12.120 | version-induced | 48 | 48 of 48 | 48 of 48 | {'0': 43, '623': 5} |
| 6.12.120 | original programs | 6 | 6 of 6 | 6 of 6 | {'0': 6} |
| 6.12.120 | syncookie test | 2 | 2 of 2 | n/a (poisoned variant already rejected) | {} |
| 6.6.163 | version-induced | 46 | 46 of 46 | 46 of 46 | {'0': 43, '1': 2, '3': 1} |
| 6.6.163 | original programs | 14 | 14 of 14 | 14 of 14 | {'0': 14} |

"Headroom K" is the largest tightening of the bounds that 7.2.8 still certifies; with K+1 the poisoned variant is rejected. K = 0
means the log-derived bound is exactly what 7.2.8 proves (43 of 48 on 6.12, 43 of 46 on 6.6); the 5 `bcc cpufreq` repairs have
headroom 623 (bound 723, 7.2.8 proves 100).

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

## 5. Per-kernel tables (guard repairs grouped by object, program and directive)

### 6.12.120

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
| syncookie test | st__test_tcp_custom_syncookie.bpf.o:tcp_custom_syncookie (x1) | `clamp(size:316:1:15:0;size:331:1:15:0;ptr:332:0:6)` | **NO** | - | yes | rejected | EQUAL 5/5 |
| syncookie test | st__test_tcp_custom_syncookie.bpf.o:tcp_custom_syncookie (x1) | `clamp(size:318:1:15:0;size:333:1:15:0;ptr:334:0:6)` | **NO** | - | yes | rejected | EQUAL 5/5 |

### 6.6.163

| set | object : program (x instances) | guard directive (popt) | certified | headroom K | same bytes | poison on old kernel | difftest |
|---|---|---|---|---|---|---|---|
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
| version-induced | st__verifier_bounds.bpf.o:reg_equal_const (x1) | `clamp(size:12:3:8:1)` | yes | 1 | yes | rejected | EQUAL 1/1 |
| version-induced | st__verifier_bounds.bpf.o:reg_not_equal_const (x1) | `clamp(size:14:3:8:1)` | yes | 1 | yes | rejected | EQUAL 1/1 |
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
