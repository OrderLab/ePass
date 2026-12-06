| run | loads | with an applied hint | accepted | violations | where |
|---|---|---|---|---|---|
| shipped v2, `BPF_F_TEST_STATE_FREQ` (checkpoint at every prune point): core fuzz (`vm-fuzzsf-v2`) | 199,800 | 4,916 | 50,108 | **0** |  |
| shipped v2, state-freq: S1 contract fuzz (`vm-s1fsf-v2`) | 93,000 | 15,262 | 2 | **0** |  |
| shipped v2, state-freq: adversarial contract fuzz `s1h_*` (`vm-s1hfsf-v2`) | 48,000 | 7,771 | 2,527 | **0** |  |
| shipped v2, state-freq: `s1_pre_prune` x3 + precision programs (n_prec_a/b/stack/stack2) x 6000 (`vm-s1sf-v2`) | 42,000 | 5,426 | 0 | **0** |  |
| **sensitivity** m4 (no containment check), core fuzz (`vm-fuzz-m4-narrow`) | 199,800 | 43,163 | 47,690 | **461** | n_loop_3000000:49, n_mask255:74, n_prec_a:47, n_prec_b:41, n_prec_stack:46, n_sub_global:2, n_sub_static_bad:137, n_unsafe:65 |
| **sensitivity** holes-v1 (earlier contract code), adversarial contract fuzz (`vm-s1hf-holes-v1`) | 48,000 | 7,771 | 2,603 | **76** | s1h_loop_mg:10, s1h_loop_nomg:10, s1h_tc:56 |
| **sensitivity** v1 (no read mark in the contract check), S1 fuzz WITHOUT state-freq (`vm-s1f-v1`) | 93,000 | 15,262 | 2 | **0** |  |
| **sensitivity** v1, `s1sf` set (state-freq) (`vm-s1sf-v1`) | 42,000 | 5,466 | 16 | **16** | s1_pre_prune:16 |
| **sensitivity** m3 (generalization is a write), `s1sf` set (`vm-s1sf-m3-liveness`) | 42,000 | 5,426 | 4 | **4** | n_prec_a:4 |
| **sensitivity** m1 (precision stops at the hint), `s1sf` set (`vm-s1sf-m1-backtrack`) | 42,000 | 5,262 | 496 | **496** | n_prec_a:205, n_prec_stack:184, n_prec_stack2:106, s1_pre_prune:1 |
