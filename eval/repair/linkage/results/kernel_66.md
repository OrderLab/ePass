# Optional second data point: Linux 6.6.163

Same objects, same variant files (made once, loaded unchanged on both kernels), same driver (tools/zrun.py, stock veristat libbpf 1.8). Raw: results/raw/baseline.6.6.jsonl, s2all.6.6.jsonl, s3.6.6.jsonl. The variants were derived from the 6.12 baseline (which programs are accepted, which static functions are called), so 6.6-only effects (programs that 6.6 accepts and 6.12 rejects: 4) are not explored.

Baseline (1,043 programs that reach a subprogram): accepted on both 300, accepted on 6.12 only 112 (6.6 rejects: e.g. may_goto, newer kfuncs, arena; or the object crashes veristat on 6.6), accepted on 6.6 only 4, rejected/not loadable on both 627.

## Static -> global (programs accepted on both kernels: 260)

Single-function flips of those programs: 448. Verdict on 6.12 / 6.6: loads/loads 68, rejected/rejected 358, loads on 6.12 only 19, loads on 6.6 only 3.

| | 6.12.120 | 6.6.163 |
|---|---|---|
| programs (accepted on both) with >= 1 static function | 260 | 260 |
| with a static function that loads as global | 62 | 53 |
| improve > 1% with the best single flip | 24 | 24 |
| median after/before of the improvers (best single flip) | 0.84 | 0.82 |

Flips that load on both: 68; after/before ratio within 0.01 on both kernels: 60, differs: 8.

Verdict disagreements (static -> global flip loads on one kernel only): 22
- bpf-examples__clang-17_-O1_nat64_kern.o nat64_ingress rewrite_icmp: 6.12 loads, 6.6 rejected
- bpf-examples__clang-17_-O2_nat64_kern.o nat64_ingress rewrite_icmp: 6.12 loads, 6.6 rejected
- bpf-examples__clang-16_-O2_nat64_kern.o nat64_ingress rewrite_icmp: 6.12 loads, 6.6 rejected
- bpf-examples__clang-15_-O2_nat64_kern.o nat64_ingress rewrite_icmp: 6.12 loads, 6.6 rejected
- st__test_xdp_noinline.bpf.o balancer_ingress_v4 parse_icmpv6: 6.12 loads, 6.6 rejected
- st__test_xdp_noinline.bpf.o balancer_ingress_v4 process_l3_headers_v6: 6.12 loads, 6.6 rejected
- st__test_xdp_noinline.bpf.o balancer_ingress_v4 send_icmp6_reply: 6.12 loads, 6.6 rejected
- st__test_xdp_noinline.bpf.o balancer_ingress_v6 parse_icmp: 6.12 loads, 6.6 rejected
- st__test_xdp_noinline.bpf.o balancer_ingress_v6 process_l3_headers_v4: 6.12 loads, 6.6 rejected
- st__test_xdp_noinline.bpf.o balancer_ingress_v6 send_icmp_reply: 6.12 loads, 6.6 rejected
- st__test_tcp_hdr_options.bpf.o estab nodata_opt_len: 6.12 rejected, 6.6 loads
- st__test_tcp_hdr_options.bpf.o estab write_nodata_opt: 6.12 rejected, 6.6 loads

Best cases on 6.6 (single flips, programs accepted on both):

| program | function | 6.6 before | 6.6 after | 6.12 before | 6.12 after |
|---|---|---|---|---|---|
| st__pyperf_subprogs.bpf.o on_event | __on_event | 29645 | 6622 | 29645 | 6426 |
| st__test_tc_dtime.bpf.o ingress_fwdns_prio101 | skb_get_type | 879 | 433 | 916 | 443 |
| st__iters.bpf.o iter_subprog_check_sta | nest_1 | 201 | 131 | 135 | 101 |
| st__test_misc_tcp_hdr_options.bpf.o misc_estab | __check_active_hdr_in | 1090 | 713 | 1102 | rejected |
| st__verifier_subprog_topo.bpf.o topo_dup_calls | dup_leaf | 7 | 5 | 7 | 5 |
| st__test_tc_dtime.bpf.o egress_host | skb_get_type | 479 | 375 | 479 | 384 |
| st__test_tc_dtime.bpf.o egress_fwdns_prio101 | skb_get_type | 493 | 387 | 498 | 399 |
| st__bind4_prog.bpf.o bind_v4_prog | misc_opts | 356 | 281 | 356 | 281 |

## Global -> static (the 174 programs rejected with a global-located message on 6.12)

| | 6.12.120 | 6.6.163 |
|---|---|---|
| programs rejected at baseline | 174 | 174 |
| repaired by some static flip | 109 | 100 |

Of the 174 programs rejected on both kernels, 109 are repaired on 6.12; 100 of those are also repaired on 6.6.
Programs repaired on 6.12 whose baseline on 6.6 is already accepted or fails for a different reason: 0.
