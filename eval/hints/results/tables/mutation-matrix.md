| test (hload args) | v2 | v1 | m1-backtrack | m2-s1-prec | m3-liveness | m4-narrow |
|---|---|---|---|---|---|---|
| -H hints/neg-prec.hint neg.o n_prec_a | rej | rej | rej | rej | rej | ACC |
| -H hints/neg-prec.hint neg.o n_prec_b | rej | rej | rej | rej | rej | ACC |
| -H hints/neg-prec-const5.hint neg.o n_prec_a | rej | rej | rej | rej | rej | ACC |
| -H hints/neg-prec-stack.hint neg.o n_prec_stack | rej | rej | rej | rej | rej | ACC |
| --state-freq -H hints/neg-prec.hint neg.o n_prec_a | rej | rej | ACC | rej | ACC | ACC |
| --state-freq -H hints/neg-prec.hint neg.o n_prec_b | rej | rej | rej | rej | rej | ACC |
| --state-freq -H hints/neg-prec-const5.hint neg.o n_prec_a | rej | rej | ACC | rej | ACC | ACC |
| --state-freq -H hints/neg-prec-stack.hint neg.o n_prec_stack | rej | rej | ACC | rej | rej | ACC |
| -H hints/s1-pre63-prune.hint --state-freq s1.o s1_pre_prune | rej | ACC | rej | ACC | rej | rej |
| -H hints/neg-prec-stack2.hint neg.o n_prec_stack2 | rej | rej | rej | rej | rej | ACC |
| --state-freq -H hints/neg-prec-stack2.hint neg.o n_prec_stack2 | rej | rej | ACC | rej | ACC | ACC |
| -H hints/neg-unsafe-narrow.hint neg.o n_unsafe | rej | rej | rej | rej | rej | ACC |
| -H hints/neg-mask255-narrow.hint neg.o n_mask255 | rej | rej | rej | rej | rej | ACC |
| -H hints/neg-loop-narrow.hint neg2.o n_loop_2000 | ACC | ACC | rej | ACC | ACC | ACC |
| -H hints/neg-loop-narrow.hint neg2.o n_loop_3000000 | rej | rej | rej | rej | rej | ACC |
| -H hints/neg-sub-static-ok.hint neg.o n_sub_static_bad | rej | rej | rej | rej | rej | ACC |
| -H hints/neg-sub-global.hint neg.o n_sub_global | rej | rej | rej | rej | rej | ACC |
