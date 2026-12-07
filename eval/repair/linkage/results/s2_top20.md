# Step 2 pilot: the 20 most expensive accepted programs with static functions (kernel 6.12.120)

Baseline = unpatched object loaded with the stock veristat (libbpf 1.8). "flip" = static -> global in the .BTF section (tools/btf_flip.py). Instructions processed are the verifier's `processed N insns`.
Raw: results/raw/s2top20.6.12.jsonl (each function alone), results/raw/s2top20_all.6.12.jsonl (all functions that loaded alone, together; re-run with log level 2 to confirm which functions were validated as global). Logs verbatim in those files.

| object | program | static fns | load as global alone | baseline insns | best single flip (insns, function) | all loadable flips together | ratio |
|---|---|---|---|---|---|---|---|
| st__test_verif_scale3.bpf.o | balancer_ingress | 1 | 0 | 837487 | - | - | - |
| st__test_verif_scale1.bpf.o | balancer_ingress | 1 | 0 | 546742 | - | - | - |
| scx__scx_cake_cake.bpf.o | cake_enqueue | 31 | 21 | 371213 | 45486 (cake_pick_idle_clean) | 28606 | 0.08 |
| st__xdp_lb_bench.bpf.o | xdp_lb_bench | 3 | 1 | 212018 | 8800 (process_packet) | 8800 | 0.04 |
| scx__scx_cake_cake.bpf.o | cake_select_cpu | 24 | 18 | 113765 | 64429 (cake_own_cores_walk) | 43049 | 0.38 |
| st__verifier_call_large_imm.bpf.o | call_large_imm_test | 2 | 1 | 65550 | 65550 (target_subprog) | 65550 | 1.00 |
| st__test_cls_redirect_subprogs.bpf.o | cls_redirect | 22 | 1 | 64049 | 64045 (pkt_checksum_fold) | 64045 | 1.00 |
| st__strobemeta_subprogs.bpf.o | on_event | 3 | 0 | 50194 | - | - | - |
| scx__scx_cake_cake.bpf.o | cake_dispatch | 21 | 14 | 42418 | 16333 (cake_claim_free) | 13350 | 0.31 |
| scx__scx_pandemonium_main.bpf.o | pandemonium_dispatch | 1 | 0 | 35177 | - | - | - |
| scx__scx_panda_main.bpf.o | panda_select_cpu | 6 | 0 | 34439 | - | - | - |
| st__pyperf_subprogs.bpf.o | on_event | 2 | 1 | 29645 | 6426 (__on_event) | 6426 | 0.22 |
| scx__scx_panda_main.bpf.o | panda_dispatch | 1 | 0 | 27847 | - | - | - |
| scx__scx_cake_cake.bpf.o | cake_cpu_release | 10 | 9 | 23899 | 13193 (cake_claim_free) | 10295 | 0.43 |
| scx__scx_panda_main.bpf.o | panda_enqueue | 7 | 0 | 23768 | - | - | - |
| bpf-examples__clang-17_-O1_nat64_kern.o | nat64_ingress | 5 | 1 | 22842 | 22842 (rewrite_icmp) | 22842 | 1.00 |
| scx__scx_pandemonium_main.bpf.o | pandemonium_select_cpu | 3 | 0 | 20098 | - | - | - |
| scx__scx_pandemonium_main.bpf.o | pandemonium_enqueue | 4 | 0 | 16032 | - | - | - |
| st__xdp_synproxy_kern.bpf.o | syncookie_xdp | 1 | 0 | 13852 | - | - | - |
| st__xdp_synproxy_kern.bpf.o | syncookie_tc | 1 | 0 | 13779 | - | - | - |

## Why the other flips are rejected (all 149 function-level flips of these 20 programs)

| outcome | function flips |
|---|---|
| loads | 67 |
| type:return | 24 |
| callee:needs_caller_fact | 19 |
| type:arg_mismatch | 18 |
| callback | 10 |
| type:void_ptr_arg | 6 |
| caller:lost_precision | 5 |
