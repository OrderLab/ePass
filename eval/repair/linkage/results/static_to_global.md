# Step 2: static -> global, verification cost on Linux 6.12.120

Kernel: **vanilla 6.12.120**, stock static veristat (libbpf 1.8), instructions processed = the verifier's `processed N insns` summed over the whole program (main + every global function, which is verified once after the main body). Patcher: tools/btf_flip.py (BTF `info` word of the FUNC entry only). Population: every program that 6.12 accepts and that reaches at least one static function (inventory.md), 327 programs (ref 313, bcf 11, old 3), all of them run (one pass of all 710 single flips took 144 s of guest time); 2 further programs are left out because the kernel refuses their .BTF (libbpf: `Error loading .BTF into kernel, BTF is optional, ignoring`), so no function has any linkage and a flip is a no-op. Raw: results/raw/s2all.6.12.jsonl (each static function flipped alone, with a log-level-2 re-run that records which functions the verifier validated as global), results/raw/s2all_all.6.12.jsonl (all functions that loaded alone, flipped together), tables results/s2_programs_all.csv, results/s2_functions_all.csv.

## Headline

- Programs with at least one static function: **327**; programs where at least one static function can be made global and the program still loads: **95 (29%)**; programs whose instruction count falls by more than 1% with the best accepted flip set: **40 (12%)**.
- Among the 40 programs that gain: median after/before = **0.84**, p10 = 0.37, p90 = 0.98, best = 0.042 (st__xdp_lb_bench.bpf.o / xdp_lb_bench 212018).
- Over all 327 programs (non-flippable counted as ratio 1.0): median ratio **1.00**, mean 0.97; summed instructions processed 2747725 -> 2063539 (24.9% less).
- Programs that matter for the complexity limit (>= 10,000 instructions processed): 24; 6 of them improve (25%); 12 have no static function that can be flipped.
- Global is not always cheaper: 9 of the 233 loadable single flips raise the instruction count (the callee is verified once for arbitrary arguments instead of once per call site with the actual ones), and for 5 programs even the best loadable flip set costs more than the original.
- The saving is concentrated: the 5 largest absolute savings (scx__scx_cake_cake/cake_enqueue, st__xdp_lb_bench/xdp_lb_bench, scx__scx_cake_cake/cake_select_cpu, scx__scx_cake_cake/cake_dispatch, st__pyperf_subprogs/on_event) account for 668828 of the 684188 instructions saved (98%); 34 of the 40 improving programs save less than 2,000 instructions.

## Distribution of the reduction per program (best flip set after/before)

| after / before | programs | of which base >= 10k insns |
|---|---|---|
| no flippable function | 232 | 12 |
| loads but no change (0.99-1.01) | 50 | 6 |
| 0.90 - 0.99 | 15 | 0 |
| 0.50 - 0.90 | 18 | 0 |
| 0.10 - 0.50 | 5 | 4 |
| < 0.10 | 2 | 2 |
| > 1.01 (only worse variants load) | 5 | 0 |

Note: for a program with no flippable function the knob is useless. For one that loads with an unchanged count, the flipped function is either never reached by the verifier or trivially cheap.

## By corpus

| set | programs with static | flippable | improve > 1% | median ratio (improving) | sum before | sum after |
|---|---|---|---|---|---|---|
| ref | 313 | 86 | 40 | 0.84 | 2670835 | 1986649 |
| bcf | 11 | 6 | 0 | - | 76836 | 76836 |
| old | 3 | 3 | 0 | - | 54 | 54 |

## Best cases (largest absolute saving)

| object | program | static fns | loadable alone | before | after | ratio | flips |
|---|---|---|---|---|---|---|---|
| scx__scx_cake_cake.bpf.o | cake_enqueue | 31 | 21 | 371213 | 28606 | 0.077 | cake_admit_direct, cake_cpu_tick_soon, cake_cross_gt_wide, cake_dsq_insert_probe... |
| st__xdp_lb_bench.bpf.o | xdp_lb_bench | 3 | 1 | 212018 | 8800 | 0.042 | process_packet |
| scx__scx_cake_cake.bpf.o | cake_select_cpu | 24 | 18 | 113765 | 43049 | 0.378 | cake_admit_direct, cake_claim_free, cake_claim_warm, cake_cpu_dsq_idle, cake_cpu... |
| scx__scx_cake_cake.bpf.o | cake_dispatch | 21 | 14 | 42418 | 13350 | 0.315 | cake_claim_free, cake_dispatch_search, cake_kick_probe, cake_llc_pool_rescue, ca... |
| st__pyperf_subprogs.bpf.o | on_event | 2 | 1 | 29645 | 6426 | 0.217 | __on_event |
| scx__scx_cake_cake.bpf.o | cake_cpu_release | 10 | 9 | 23899 | 10295 | 0.431 | cake_claim_free, cake_kick_probe, cake_nrq_probe, cake_own_cores_walk, cake_prob... |
| st__test_tc_dtime.bpf.o | ingress_fwdns_prio101 | 1 | 1 | 916 | 443 | 0.484 | skb_get_type |
| scx__scx_flow_main.bpf.o | flow_init | 2 | 1 | 874 | 774 | 0.886 | flow_sample_cpu |
| scx__scx_mlfq_main.bpf.o | mlfq_init | 2 | 1 | 874 | 774 | 0.886 | mlfq_sample_cpu |
| st__test_tc_dtime.bpf.o | egress_fwdns_prio101 | 1 | 1 | 498 | 399 | 0.801 | skb_get_type |
| scx__scx_mitosis_mitosis.bpf.o | mitosis_enqueue | 20 | 13 | 3082 | 2987 | 0.969 | __COMPAT_scx_bpf_cpu_curr, account_subcell_llc_enqueue, choose_task_llc, kick_su... |
| st__test_tc_dtime.bpf.o | egress_host | 1 | 1 | 479 | 384 | 0.802 | skb_get_type |
| st__bind4_prog.bpf.o | bind_v4_prog | 3 | 3 | 356 | 276 | 0.775 | bind_reuseport, bind_to_device, misc_opts |
| scx__scx_cake_cake.bpf.o | cake_running | 10 | 9 | 484 | 406 | 0.839 | cake_cpu_curr, cake_frontier_candidate, cake_frontier_step, cake_probe_hop, cake... |
| st__bind6_prog.bpf.o | bind_v6_prog | 3 | 3 | 421 | 347 | 0.824 | bind_reuseport, bind_to_device, misc_opts |
| st__test_tc_dtime.bpf.o | egress_fwdns_prio100 | 1 | 1 | 400 | 333 | 0.833 | skb_get_type |
| st__test_tc_dtime.bpf.o | ingress_host | 1 | 1 | 398 | 334 | 0.839 | skb_get_type |
| st__test_tc_dtime.bpf.o | ingress_fwdns_prio100 | 1 | 1 | 372 | 309 | 0.831 | skb_get_type |
| scx__scx_mlfq_main.bpf.o | mlfq_dispatch | 3 | 1 | 599 | 546 | 0.912 | mlfq_queued_ahead |
| scx__scx_flow_main.bpf.o | flow_dispatch | 3 | 1 | 598 | 545 | 0.911 | flow_queued_ahead |

## Best cases (smallest ratio, base >= 1,000)

| object | program | before | after | ratio | flips |
|---|---|---|---|---|---|
| st__xdp_lb_bench.bpf.o | xdp_lb_bench | 212018 | 8800 | 0.042 | process_packet |
| scx__scx_cake_cake.bpf.o | cake_enqueue | 371213 | 28606 | 0.077 | cake_admit_direct, cake_cpu_tick_soon, cake_cross_gt_wide, cake_dsq_insert_probe... |
| st__pyperf_subprogs.bpf.o | on_event | 29645 | 6426 | 0.217 | __on_event |
| scx__scx_cake_cake.bpf.o | cake_dispatch | 42418 | 13350 | 0.315 | cake_claim_free, cake_dispatch_search, cake_kick_probe, cake_llc_pool_rescue, ca... |
| scx__scx_cake_cake.bpf.o | cake_select_cpu | 113765 | 43049 | 0.378 | cake_admit_direct, cake_claim_free, cake_claim_warm, cake_cpu_dsq_idle, cake_cpu... |
| scx__scx_cake_cake.bpf.o | cake_cpu_release | 23899 | 10295 | 0.431 | cake_claim_free, cake_kick_probe, cake_nrq_probe, cake_own_cores_walk, cake_prob... |
| scx__scx_mitosis_mitosis.bpf.o | mitosis_enqueue | 3082 | 2987 | 0.969 | __COMPAT_scx_bpf_cpu_curr, account_subcell_llc_enqueue, choose_task_llc, kick_su... |
| st__test_usdt.bpf.o | usdt12 | 2440 | 2397 | 0.982 | bpf_usdt_cookie |

## Single flips that load: did the verifier really validate the function as global? (log level 2 re-run)

| outcome | flips |
|---|---|
| same count; function never validated (call sites unreachable or removed as dead code) | 120 |
| same count; validated as global (cost unchanged) | 53 |
| reduces; function validated as global | 53 |
| increases; validated | 9 |

## Function-level outcomes (every static function flipped alone, 710 flips)

| outcome | flips | share |
|---|---|---|
| loads as global | 233 | 33% |
| global rule: return type must be int/enum (function returns void / pointer / struct) | 138 | 19% |
| function is a callback (referenced by PSEUDO_FUNC): `callback function not static` | 92 | 13% |
| caller's argument does not match the BTF prototype as a global (type or size of the pointed object) | 88 | 12% |
| rejected inside the callee: it relies on a fact the caller proved (non-NULL, bounds, initialisation) | 78 | 11% |
| global rule: pointer argument whose pointee size cannot be determined (void *, forward-declared struct) | 52 | 7% |
| rejected in the caller after the call: pointer/stack facts forgotten across the global call | 24 | 3% |
| global call while a lock / preemption disabled | 4 | 1% |
| veristat crash | 1 | 0% |

### Check of the static BTF-prototype predictor (inventory.md: `proto-as-global`) against the kernel

| predicted legal as global | kernel outcome | flips |
|---|---|---|
| yes | loads, function validated as global | 115 |
| yes | type-rejected | 88 |
| yes | callee:needs_caller_fact | 78 |
| yes | loads, function never validated (call sites not reached) | 49 |
| yes | callback | 30 |
| yes | caller:lost_precision | 24 |
| yes | lock_or_preempt | 3 |
| yes | crash | 1 |
| no | type-rejected | 190 |
| no | loads, function never validated (call sites not reached) | 69 |
| no | callback | 62 |
| no | lock_or_preempt | 1 |

A prototype the predictor calls illegal must never be validated as global (`no / loads, function validated as global` must be 0); a legal prototype can still be rejected because the actual arguments or the body do not satisfy the global-function rules.

## Does the call-site count predict the gain? (loadable single flips)

| call sites of the function | loadable flips | median after/before | flips with > 1% reduction |
|---|---|---|---|
| 1 | 82 | 1.000 | 15 |
| 2-3 | 47 | 1.000 | 9 |
| 4-9 | 74 | 1.000 | 29 |
| >= 10 | 30 | 1.000 | 0 |

# Step 2b: programs 6.12 rejects with a complexity message that have static functions (does any flip make them load?)

Kernel: **vanilla 6.12.120**. Complexity messages searched: `BPF program is too large. Processed N insn`, `The sequence of 8193 jumps is too complex`, `too many states`, E2BIG. Where they occur on 6.12: ref (the reference objects): 1 program (st__verifier_liveness_exp); BCF: 0 (the stock BCF run: no `too large`/`8193 jumps` in any of the 10,358 programs); original evaluation programs and BPFix: 0; the compiler matrix (the other compile configurations of the reference set, supplementary): 28 rows (K11). **22 of those 28 have no subprogram at all (the knob cannot help)**, so 7 programs (1 ref + 6 Q612 rows) have static functions. Raw: results/raw/s2b.6.12.jsonl (each static function alone), s2b_all.6.12.jsonl (all static functions at once), btffix.6.12.jsonl.

| program | config | static fns | each alone | all static at once | verdict |
|---|---|---|---|---|---|
| st__loop6.bpf.o trace_virtqueue_add_sgs | c21-O0 | 2 | complexity x2 | complexity | no flip loads; kernel refuses the object's .BTF (flip is a no-op) |
| st__test_cls_redirect_dynptr.bpf.o cls_redirect | c21-O0 | 23 | complexity x23 | complexity | no flip loads; kernel refuses the object's .BTF (flip is a no-op) |
| st__test_cls_redirect_subprogs.bpf.o cls_redirect | c21-O0 | 22 | complexity x22 | complexity | no flip loads; kernel refuses the object's .BTF (flip is a no-op) |
| st__strobemeta_bpf_loop.bpf.o on_event | gcc-O1 | 1 | callback x1 | callback | no flip loads |
| st__cpumask_success.bpf.o test_global_mask_nested_deep_r | gcc-O2 | 1 | complexity x1 | complexity | no flip loads |
| st__cpumask_success.bpf.o test_global_mask_nested_deep_a | gcc-Os | 3 | type:arg_mismatch x1, type:return x1, complexity x1 | type:arg_mismatch | no flip loads |
| st__verifier_liveness_exp.bpf.o liveness_exponential_complexit | default (clang-21 -O2) | 7 | complexity x7 | NOT LOADED by design: call tree has 797193877551 nodes (see below) | no flip loads |

Readings:

- **No complexity rejection of the corpora is fixed by a single static -> global flip, and none by flipping every static function at once.** Where the flip is possible it does not touch the real cause (the same `8193 jumps` / `too large` message comes back with an unchanged or similar instruction count), or a callee is not a legal global (pointer return, callback).
- `st__verifier_liveness_exp` (the selftest that exists to be exponential: 7 chained subprograms, each calling the next 50 times, 50^7 = 7.8e11 call paths): flipping all seven to global makes `do_check` ACCEPT it (each function is verified once), but the load then spends its time in `check_max_stack_depth_subprog`, which walks the call tree without memoisation: the veristat process in the guest ran for more than 20 minutes at 100% of a vCPU, did not react to SIGTERM or SIGKILL (the loop has no signal check), and was still running when this was written; sysrq-l backtraces and `addr2line` on the 6.12 vmlinux put it in verifier.c:6290-6450 called from bpf_check (line 23328, which only runs after do_check_main and do_check_subprogs returned 0). So the verdict 'verifier accepts' is real but the load does not complete in useful time. The static version is rejected in 0.8 s with `BPF program is too large`.
- Reduced copies of this selftest show the mechanism and the price (logs/stackwalk_timing_612.log; chain of D subprograms, each calling the next 50 times; instructions processed / verifier time as reported by veristat):

| D | static | all global | call-tree nodes |
|---|---|---|---|
| 2 | 12,752 insns (2.2 ms) | 306 insns, 80 us | 2.6e3 |
| 3 | 637,752 insns (accepted, 311 ms) | 458 insns, 940 us | 1.3e5 |
| 4 | **rejected: too large (1,000,001 insns after 0.5 s)** | **accepted: 610 insns, 48 ms** | 6.4e6 |
| 5 | **rejected: too large (0.63 s)** | **accepted: 762 insns, 2.43 s** | 3.2e8 |
| 7 (the selftest) | rejected: too large (0.8 s) | do_check accepts; stack-depth walk 8e11 nodes, estimated ~100 minutes (7.6 ns per node measured from D=4 and D=5) | 8e11 |

  D=4 and D=5 are genuine complexity rejections fixed by the flip (instructions processed fall from over a million to a few hundred), and the time moves to `check_max_stack_depth` (x50 per level, linear in call-tree nodes). Static linkage protects the kernel from this walk on such programs because it fails earlier at the 1M instruction limit; global linkage removes that protection. A tool must therefore bound the number of call paths (tools/callpaths.py computes the tree size from the bytecode) before it tries a flip; variants above 2e8 scanned instructions are skipped by the batch builders (`skipped.csv`).
- The -O0 objects of the compiler matrix (cls_redirect, loop6): the kernel rejects their `.BTF` (`FUNC cls_redirect type_id=17 Invalid arg#1`: clang -O0 leaves FUNC_PROTO parameters anonymous), libbpf then loads the program without BTF ('BTF is optional, ignoring'), so every function is static whatever the object says. tools/btf_flip.py `--fix-nameless-args` repairs this in place (gives each anonymous parameter the name_off of the function's own name; the size does not change, 61/89/4 parameters patched); the repaired objects load with BTF and the flips are then effective: **still no load** (55 variants, results/raw/btffix.6.12.jsonl): all-global is refused at the first call (a function returning a pointer / struct), the legal-prototype subset is rejected inside a callee (`R1 invalid mem access 'mem_or_null'`) or at a call, and no single flip clears the 8193-jump limit.

