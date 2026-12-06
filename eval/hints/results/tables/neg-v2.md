```
n_unsafe nohint: REJECT                                                                              | FAIL err=-13 insns=     5 h/app/ign=-/-/- "R2 unbounded memory access, make sure to bounds check any s
n_unsafe unsafe-narrow: REJECT, narrowing ignored (applied=0)                                        | FAIL err=-13 insns=     5 h/app/ign=1/0/1 "R2 unbounded memory access, make sure to bounds check any s
n_unsafe unsafe-equal: REJECT, equal range applied (identity)                                        | FAIL err=-13 insns=     5 h/app/ign=1/1/0 "R2 unbounded memory access, make sure to bounds check any s
n_unsafe unsafe-full: REJECT, full range applied                                                     | FAIL err=-22 insns=     4 h/app/ign=1/1/0 "math between map_value pointer and register with unbounded 
n_unsafe unsafe-ptr: REJECT, pointer offset widened                                                  | FAIL err=-13 insns=     5 h/app/ign=1/1/0 "R2 unbounded memory access, make sure to bounds check any s
n_mask255 nohint: REJECT                                                                             | FAIL err=-13 insns=     5 h/app/ign=-/-/- "R1 max value is outside of the allowed memory range"
n_mask255 mask255-narrow: REJECT, narrowing ignored                                                  | FAIL err=-13 insns=     5 h/app/ign=1/0/1 "R1 max value is outside of the allowed memory range"
n_mask63 nohint: ACCEPT                                                                              | OK   err=  0 insns=     7 h/app/ign=-/-/- 
n_mask63 mask63-wide: REJECT (hint too wide -> access check fails)                                   | FAIL err=-13 insns=     5 h/app/ign=1/1/0 "R1 max value is outside of the allowed memory range"
n_mask63 mask63-equal: ACCEPT (hint equals verifier range)                                           | OK   err=  0 insns=     7 h/app/ign=1/1/0 
n_mask63 mask63-ptrwide: REJECT (pointer offset hint too wide)                                       | FAIL err=-13 insns=     5 h/app/ign=1/1/0 "R1 max value is outside of the allowed memory range"
n_ptr nohint: ACCEPT                                                                                 | OK   err=  0 insns=     9 h/app/ign=-/-/- 
n_ptr ptr-ctx: ACCEPT, ctx hint ignored                                                              | OK   err=  0 insns=     9 h/app/ign=1/0/1 
n_ptr ptr-pkt: ACCEPT, packet/data_end/fp hints ignored                                              | OK   err=  0 insns=     9 h/app/ign=3/0/3 
n_ptr ptr-fp: ACCEPT, empty stack slot hint ignored                                                  | OK   err=  0 insns=     9 h/app/ign=1/0/1 
n_prec_a nohint: REJECT                                                                              | FAIL err=-13 insns=    15 h/app/ign=-/-/- "R1 min value is outside of the allowed memory range"
n_prec_a prec: REJECT (safe path first; hint applied there; unsafe path must NOT be pruned)          | FAIL err=-13 insns=    15 h/app/ign=1/1/1 "R1 min value is outside of the allowed memory range"
n_prec_b nohint: REJECT                                                                              | FAIL err=-13 insns=     9 h/app/ign=-/-/- "R1 min value is outside of the allowed memory range"
n_prec_b prec: REJECT (unsafe path first)                                                            | FAIL err=-13 insns=     9 h/app/ign=1/0/1 "R1 min value is outside of the allowed memory range"
n_prec_a prec-const5: REJECT (hint [5,5] only fits the safe path)                                    | FAIL err=-13 insns=    15 h/app/ign=1/1/1 "R1 min value is outside of the allowed memory range"
n_prec_ok nohint: ACCEPT                                                                             | OK   err=  0 insns=    17 h/app/ign=-/-/- 
n_prec_ok prec: ACCEPT (hint applies to both paths)                                                  | OK   err=  0 insns=    17 h/app/ign=1/2/0 
n_prec_ok prec-const5: ACCEPT (hint [5,5] fits one path only)                                        | OK   err=  0 insns=    17 h/app/ign=1/1/1 
n_prec_stack nohint: REJECT                                                                          | FAIL err=-13 insns=    19 h/app/ign=-/-/- "R1 min value is outside of the allowed memory range"
n_prec_stack prec-stack: REJECT (stack slot hint)                                                    | FAIL err=-13 insns=    19 h/app/ign=1/1/1 "R1 min value is outside of the allowed memory range"
n_spill_ok nohint: ACCEPT                                                                            | OK   err=  0 insns=    21 h/app/ign=-/-/- 
n_spill_ok prec-stack: ACCEPT (stack slot hint applied)                                              | OK   err=  0 insns=    21 h/app/ign=1/2/0 
n_spill_ok prec-stack-wide: ACCEPT, hint too wide for the later access? [0,1000] must REJECT         | FAIL err=-13 insns=    11 h/app/ign=1/1/0 "R1 max value is outside of the allowed memory range"
n_prec_a nohint: REJECT                                                                              | FAIL err=-13 insns=    15 h/app/ign=-/-/- "R1 min value is outside of the allowed memory range"
n_prec_a prec: REJECT (safe path first; hint applied there; unsafe path must NOT be pruned)          | FAIL err=-13 insns=    15 h/app/ign=1/1/1 "R1 min value is outside of the allowed memory range"
n_prec_b nohint: REJECT                                                                              | FAIL err=-13 insns=     9 h/app/ign=-/-/- "R1 min value is outside of the allowed memory range"
n_prec_b prec: REJECT (unsafe path first)                                                            | FAIL err=-13 insns=     9 h/app/ign=1/0/1 "R1 min value is outside of the allowed memory range"
n_prec_a prec-const5: REJECT (hint [5,5] only fits the safe path)                                    | FAIL err=-13 insns=    15 h/app/ign=1/1/1 "R1 min value is outside of the allowed memory range"
n_prec_ok nohint: ACCEPT                                                                             | OK   err=  0 insns=    17 h/app/ign=-/-/- 
n_prec_ok prec: ACCEPT (hint applies to both paths)                                                  | OK   err=  0 insns=    17 h/app/ign=1/2/0 
n_prec_ok prec-const5: ACCEPT (hint [5,5] fits one path only)                                        | OK   err=  0 insns=    17 h/app/ign=1/1/1 
n_prec_stack nohint: REJECT                                                                          | FAIL err=-13 insns=    19 h/app/ign=-/-/- "R1 min value is outside of the allowed memory range"
n_prec_stack prec-stack: REJECT (stack slot hint)                                                    | FAIL err=-13 insns=    19 h/app/ign=1/1/1 "R1 min value is outside of the allowed memory range"
n_spill_ok nohint: ACCEPT                                                                            | OK   err=  0 insns=    21 h/app/ign=-/-/- 
n_spill_ok prec-stack: ACCEPT (stack slot hint applied)                                              | OK   err=  0 insns=    21 h/app/ign=1/2/0 
n_spill_ok prec-stack-wide: ACCEPT, hint too wide for the later access? [0,1000] must REJECT         | FAIL err=-13 insns=    11 h/app/ign=1/1/0 "R1 max value is outside of the allowed memory range"
n_loop_2000 nohint: ACCEPT                                                                           | OK   err=  0 insns= 18002 h/app/ign=-/-/- 
n_loop_2000 loop-narrow: ACCEPT but slow: hint [0,999] fits only the first 1000 iterations           | OK   err=  0 insns=  9023 h/app/ign=1/1/1002 
n_loop_2000 loop-exact2000: ACCEPT, O(1): exact range                                                | OK   err=  0 insns=    23 h/app/ign=1/3/0 
n_loop_3000000 nohint: REJECT (unsafe: arr is 1 MiB)                                                 | FAIL err= -7 insns=1000001 h/app/ign=-/-/- "BPF program is too large. Processed 1000001 insn"
n_loop_3000000 loop-narrow: REJECT, narrow hint                                                      | FAIL err= -7 insns=1000001 h/app/ign=1/1/111110 "BPF program is too large. Processed 1000001 insn"
n_loop_3000000 loop-true3M: REJECT, true range hint (access check fails)                             | FAIL err=-13 insns=     7 h/app/ign=1/1/0 "R2 max value is outside of the allowed memory range"
n_sub_static_ok nohint: ACCEPT                                                                       | OK   err=  0 insns=    10 h/app/ign=-/-/- 
n_sub_static_ok sub-static-ok: ACCEPT, hint inside static callee (frame 1)                           | OK   err=  0 insns=    10 h/app/ign=1/1/0 
n_sub_static_ok sub-static-wide: REJECT, too-wide hint inside callee                                 | FAIL err=-13 insns=     8 h/app/ign=1/1/0 "R2 max value is outside of the allowed memory range"
n_sub_static_bad nohint: REJECT                                                                      | FAIL err=-13 insns=     8 h/app/ign=-/-/- "R2 max value is outside of the allowed memory range"
n_sub_static_bad sub-static-ok: REJECT, narrowing hint inside callee ignored                         | FAIL err=-13 insns=     8 h/app/ign=1/0/1 "R2 max value is outside of the allowed memory range"
n_sub_global nohint: REJECT (global callee verified with unknown arg)                                | FAIL err=-13 insns=     9 h/app/ign=-/-/- "R2 unbounded memory access, make sure to bounds check any s
n_sub_global sub-global: REJECT: GENERALIZE cannot narrow the argument (needs CONTRACT)              | FAIL err=-13 insns=     9 h/app/ign=1/0/1 "R2 unbounded memory access, make sure to bounds check any s
n_mask63 garbage-kind0: load fails (-EINVAL) or hint ignored; never accepted-with-effect             | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: unknown kind 0"
n_mask63 garbage-kind9: load fails (-EINVAL) or hint ignored; never accepted-with-effect             | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: unknown kind 9"
n_mask63 garbage-lockind7: load fails (-EINVAL) or hint ignored; never accepted-with-effect          | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: bad location 7/1"
n_mask63 garbage-reg12: load fails (-EINVAL) or hint ignored; never accepted-with-effect             | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: bad location 0/12"
n_mask63 garbage-regm1: load fails (-EINVAL) or hint ignored; never accepted-with-effect             | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: bad location 0/-1"
n_mask63 garbage-stack-4: load fails (-EINVAL) or hint ignored; never accepted-with-effect           | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: bad location 1/-4"
n_mask63 garbage-stack-520: load fails (-EINVAL) or hint ignored; never accepted-with-effect         | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: bad location 1/-520"
n_mask63 garbage-stack+8: load fails (-EINVAL) or hint ignored; never accepted-with-effect           | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: bad location 1/8"
n_mask63 garbage-stack0: load fails (-EINVAL) or hint ignored; never accepted-with-effect            | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: bad location 1/0"
n_mask63 garbage-umin-gt-umax: load fails (-EINVAL) or hint ignored; never accepted-with-effect      | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: empty range"
n_mask63 garbage-smin-gt-smax: load fails (-EINVAL) or hint ignored; never accepted-with-effect      | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: empty range"
n_mask63 garbage-insn-beyond: load fails (-EINVAL) or hint ignored; never accepted-with-effect       | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: bad insn_off 99999"
n_mask63 garbage-insn-ldimm64-2nd: load fails (-EINVAL) or hint ignored; never accepted-with-effect  | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: bad insn_off 3"
n_mask63 garbage-kind-contract-pre: load fails (-EINVAL) or hint ignored; never accepted-with-effect | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[0]: bad contract"
n_mask63 one: malformed attr: --rec-size 8                                                           | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 ""
n_mask63 one: malformed attr: --rec-size 42                                                          | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 ""
n_mask63 one: malformed attr: --rec-size 44                                                          | FAIL err= -7 insns=     0 h/app/ign=-1/-1/-1 ""
n_mask63 one: malformed attr: --rec-size 48                                                          | FAIL err= -7 insns=     0 h/app/ign=-1/-1/-1 ""
n_mask63 one: malformed attr: --rec-size 300                                                         | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 ""
n_mask63 one: malformed attr: --cnt 0                                                                | OK   err=  0 insns=     7 h/app/ign=-1/-1/-1 
n_mask63 one: malformed attr: --cnt 100000                                                           | FAIL err= -7 insns=     0 h/app/ign=-1/-1/-1 ""
n_mask63 one: malformed attr: --cnt 3                                                                | FAIL err=-22 insns=     0 h/app/ign=-1/-1/-1 "hint_info[1]: bad insn_off 33"
n_mask63 one: malformed attr: --bad-ptr                                                              | FAIL err=-14 insns=     0 h/app/ign=-1/-1/-1 ""
n_unpriv nohint: unprivileged, no hints: ACCEPT                                                      | OK   err=  0 insns=     2 h/app/ign=-/-/- 
n_unpriv one: unprivileged WITH hints: EPERM                                                         | FAIL err= -1 insns=     0 h/app/ign=-1/-1/-1 ""
```
