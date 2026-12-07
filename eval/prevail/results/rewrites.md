# Hand rewrites that make PREVAIL accept programs it rejects (verdicts of the stock PREVAIL CLI)

Reproduce with `rewrites/run_all.sh` (the real objects are patched in place with `scripts/patch_insn.py` and `scripts/rq_patch_all.py`).
**None of the rewritten programs was loaded into Linux**: that they keep the program's meaning is argued from the edit, not tested.
The reduced C cases for rows A (reduced), B and D are derived from corpus programs and are not part of this tree (see README); only their verdicts are kept here.

| | Program | Rewrite | PREVAIL before | PREVAIL after |
|---|---|---|---|---|
| A | four real `runqslower` programs (`handle_sched_wakeup`, `handle_sched_wakeup_new`, `handle_sched_switch`, and the `tp_btf` `sched_switch`) | the jump that enters the loop is retargeted to the exit test and the exit test `if r1 == 16` becomes `if r1 >= 16` (two instructions edited in place) | FAIL x4 | PASS x4 (`bitesize`, same edit: the loop error disappears, one platform error remains) |
| A' | the same programs, only the exit test edited (one byte) | `==` to `>=` | FAIL | still FAIL on the stock CLI; PASS when assertions are checked on final invariants (a variant of the driver that is not in this tree) |
| A'' | reduced C from `runqslower`; and the counted loop `l1_N` of `hints/progs` (`rewrites/l1_head.bpf.c`) | explicit `if (i >= N) break;` at the top of the body, on an opaque copy of the counter | FAIL | PASS (`l1` for N = 100, 150000, 200000, 1000000; Linux rejects the original `l1` shapes from N = 200000 on the 1,000,000-instruction limit; the rewritten shape was not measured on Linux) |
| B | reduced C from `biostacks` / `tcptop` | tail duplication: the code after the stack-or-map-value pointer merge is copied into both arms | FAIL (same message class as the real program) | PASS |
| C | real `runqlen` `do_sample` | one instruction edited in place: `if w0 > 0x7f` becomes `if r2 > 0x7f` (the compare is applied to the copy that is used) | FAIL | PASS |
| D | reduced C from `tcpconnect` | index re-derived at the use: `filter_ports[j & 63]` | FAIL | PASS |

Reading. Rows A and C are in-place edits of real compiled objects; B and D are source-level re-expressions of the reduced cases that produce the intended bytecode.
