| test | earlier contract code, kernel holes-v1 (before the soundness fixes) | shipped v2 (after) |
|---|---|---|
| hole 1: PRE [0,63], callee whose insn 0 is a may_goto loop header (`s1h_loop_mg`) | ACCEPT (insns 23, applied 3) | REJECT (insns 18, applied 1) "math between map_value pointer and register with unbounded" |
| hole 1: same loop header without may_goto (`s1h_loop_nomg`) | ACCEPT (insns 22, applied 2) | REJECT (insns 16, applied 1) "math between map_value pointer and register with unbounded" |
| (c) POST on the exception callback (`s1h_exc`) | REJECT (insns 0) "hint_info[0]: bad contract" | REJECT (insns 0) "hint_info[0]: bad contract" |
| (c) PRE on the exception callback (`s1h_exc2`) | REJECT (insns 0) "hint_info[0]: bad contract" | REJECT (insns 0) "hint_info[0]: bad contract" |
| (b2) no hint: tail call in a global function (`s1h_tc`) | ACCEPT (insns 16), retval 111 | ACCEPT (insns 16), retval 111 |
| (b2) POST [0,63] on that function: tail call returns 1000 into the caller | ACCEPT (insns 12, applied 1), retval 222 | REJECT (insns 9, applied 1) "tail call in func#1 which has a CONTRACT_POST hint" |
| (d) no hint, freplace extension returning 1000 (`s1h_frep`) | ACCEPT (insns 14), EXT attached ext_g_fr over g_fr, retval 111 | ACCEPT (insns 14), EXT attached ext_g_fr over g_fr, retval 111 |
| (d) POST [0,63] on the replaced function | ACCEPT (insns 10, applied 1), EXT attached ext_g_fr over g_fr, retval 222 | ACCEPT (insns 10, applied 1), EXT load err=-22, retval 222 |
| (a) GENERALIZE [0,63] at the callee entry / loop header | REJECT (insns 9, applied 0) "math between map_value pointer and register with unbounded" | REJECT (insns 9, applied 0) "math between map_value pointer and register with unbounded" |
| (a) GENERALIZE [0,63] at a global callee entry (`n_sub_global`) | REJECT (insns 9, applied 0) "R2 unbounded memory access, make sure to bounds check any " | REJECT (insns 9, applied 0) "R2 unbounded memory access, make sure to bounds check any " |
| (a) GENERALIZE full range at a global callee entry | REJECT (insns 9, applied 1) "R2 unbounded memory access, make sure to bounds check any " | REJECT (insns 9, applied 1) "R2 unbounded memory access, make sure to bounds check any " |
| (a) GENERALIZE [0,63] at a `bpf_loop` callback entry | REJECT (insns 11, applied 0) "math between map_value pointer and register with unbounded" | REJECT (insns 11, applied 0) "math between map_value pointer and register with unbounded" |
| (c) PRE on a global function used as callback (`s1h_gcb`) | REJECT (insns 5, applied 0) "callback function not static" | REJECT (insns 5, applied 0) "callback function not static" |
