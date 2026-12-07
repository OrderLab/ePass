# ref100np

| id | obj | prog | sec | status | orig_processed | base_processed | best_processed | ratio_vs_base | ratio_vs_orig | base_peak | best_peak | base_vtime_us | best_vtime_us | insns_added | kept_sites | kept_flips | kept | cands | probed | loads | search_wall_ms | stopped | time_ratio | complexity_outcome | note |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ref037 | st__pyperf600_bpf_loop.bpf.o | on_event | raw_tracepoint/kfree_skb | no-gain | 4251 | 4074 | 4074 |  | 1.043 | 318 | 318 | 1543 | 1543 | 0 | 0 | 0 |  | 34 | 34 | 25 | 187 | search exhausted |  |  |  |
| ref038 | st__timer.bpf.o | test1 | fentry/bpf_fentry_test1 | no-gain | 4240 | 4813 | 4813 |  | 0.881 | 71 | 71 | 608 | 608 | 0 | 0 | 0 |  | 2 | 2 | 2 | 17 | search exhausted |  |  |  |
| ref041 | st__strobemeta_bpf_loop.bpf.o | on_event | raw_tracepoint/kfree_skb | improved<1.1x | 2735 | 2996 | 2807 | 1.067 | 0.974 | 256 | 247 | 1499 | 1357 | 19 | 1 | 0 | 116:at=706 | 53 | 53 | 57 | 275 | search exhausted |  |  |  |
| ref054 | st__setget_sockopt.bpf.o | socket_post_create | lsm_cgroup/socket_post_create | loader-cannot-load-original | 0 | 0 | - |  |  | 0 | 0 | 38 | 38 | 0 | 0 | 0 |  | 16 | 16 | 28 | 70 | search exhausted |  |  |  |
| ref062 | st__verifier_iterating_callbacks.bpf.o | bpf_loop_iter_limit_nested | socket | no-gain | 623 | 623 | 623 |  | 1.0 | 41 | 41 | 190 | 190 | 0 | 0 | 0 |  | 0 | 0 | 0 | 9 | no candidates |  |  |  |
| ref072 | st__timer.bpf.o | test2 | fentry/bpf_fentry_test2 | no-gain | 447 | 491 | 491 |  | 0.91 | 42 | 42 | 201 | 201 | 0 | 0 | 0 |  | 1 | 1 | 1 | 15 | search exhausted |  |  |  |
| ref084 | st__bpf_loop.bpf.o | stack_check | fentry/__x64_sys_nanosleep | no-gain | 292 | 302 | 302 |  | 0.967 | 25 | 25 | 185 | 185 | 0 | 0 | 0 |  | 12 | 12 | 26 | 37 | search exhausted |  |  |  |
