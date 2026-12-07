# Repair directives applied in the right function: before and after the fix (Linux 6.12.120)

A repair directive of the log-driven loop names an instruction by its index in the whole program, but each function is compiled on
its own with function-local numbering. Before the fix, `clamp` and `remat` compared the global index with local numbers in every
function: a guard meant for the main function was also placed in any subprogram that had a fitting instruction at that local
number, and a directive that named an instruction inside a subprogram was applied nowhere. The fix applies a directive once, in
the function that owns the index, and treats an index that names no instruction as an error (the loop then drops it and tries its
next rung). This directory's scripts re-run the loop with a build before and a build after the fix on the same inputs.

Method. Every job runs the loop twice in a 6.12.120 guest, once with the build before the fix and once with the fixed build
(`EPASS_LOAD_BEFORE`, `EPASS_LOAD`), followed by a raw dump of the relocated original. Placement of guards is analysed on the host
by compiling the dump with the offline compiler of both builds (`EPASS_TOOL_BEFORE`, `EPASS_TOOL`) with the `poison` option, so
that every trap block is recognisable; nothing is loaded on the host. The job list had 920 jobs: the 417 compiler-matrix
instances the default pipeline leaves, the version-induced corpus lists (136 + 14), the build of the 7.2.8 corpus of the
`test_tcp_custom_syncookie` test, the 235 BPFix cases, 36 object files of the original evaluation programs, and the 81 programs of
the proof-transfer step.

## 1. Corrected counts of the directive-scope fix (merged tree; the repository tree's counts are in section 6)

| reported count (before the fix) | value | built with a guard in the wrong function | still a repair after the fix | **corrected value** |
|---|---|---|---|---|
| compiler matrix, class 3 guards beyond classes 1 and 2 | 4 | **4** (`test_tcp_custom_syncookie` c21-Oz, `test_tc_dtime` gcc-O2 x3; 7 spurious guards) | **4** (same directives, spurious guards gone; syncookie **certified**; the three `test_tc_dtime` have no oracle and equal the reference build on 504 of 504 inputs) | **21** = the 4 + **17 new** guard repairs (multi-function programs whose directive indices lie in subprograms; none has an oracle: 13 equal the reference build on every input, 1 (`softirq_exit_btf`) is byte-identical to a tested one, 3 (`setget_sockopt`) cannot be test-run) |
| compiler matrix, class 3 narrowings | 19 | 0 (all single-function) | 19 (byte-identical) | **19** |
| compiler matrix, class 3 total | 23 | 4 | 23 | **40** (guard 21, narrowed 19). Genuine outside -O0: 23 -> **34** (guard 15); genuine at -O0: 0 -> **6** (guard 6); distinct programs repaired by classes 1+2+3: 204 -> **208** (all rejections), 201 -> **205** (genuine) |
| BPFix: guards / narrowings | 15 / 8 | 0 (all single-function) | 15 / 8 (byte-identical) | **15 / 8** |
| version-induced corpus on 6.12: guard repairs | 52 (31 loop + 21 proof transfer) | 0 (all single-function) | 52 (byte-identical) | **52**; no-guard repairs: 24, unchanged |
| the 7.2.8 corpus build of the syncookie test | 1 guard, not certified | 1 (2 spurious guards) | 1 | **1, certified** |
| certified guard repairs on 6.12.120 (see ../../certify/results/certificates_merged.md) | 58 of 60 | 2 (the two syncookie builds) | 2 | **60 of 60** (the 52 + 6 single-function guards are covered by byte identity; the two syncookie builds are certified) |
| original evaluation programs (36 objects): guard / narrowing / exact `remat` | 8 / 4 / 4 | 0 (all single-function) | 8 / 4 / 4 (byte-identical) | **8 / 4 / 4** |
| proof transfer (newer verifier's ranges) | 21 loads | 0 (all single-function) | 21 (byte-identical) | **21** |

Five reported guard repairs were built with a guard in the wrong function (9 spurious guards in total, 2 + 2 in `siphash_2u64`,
2 + 1 + 2 in `skb_get_type`); all five remain repairs after the fix. Before the fix 2 of the three `test_tc_dtime` gcc-O2 repairs
differed from the reference build on 112 of 504 inputs (section 4). No other reported count changes. The 17 added repairs carry the
caveat of every repair without an oracle: none is certified.

All 159 single-function loads of the 920 jobs have the same directive string and byte-identical final programs before and after
the fix (map file descriptors and kfunc ids masked). The new "names no instruction" escalation fired in 12 jobs, all rejected
before and after.

## 2. Multi-function programs: loop result before and after the fix

Columns: the directive the loop found with the build before the fix and with the fixed build; guards in functions other than the
intended one in the program lowered by the build before the fix; verdicts; evidence after the fix.

| program (configuration, object, program) | functions | directive before the fix (loop of the unmodified tree) | directive after the fix | guards outside the intended function in the lowered program before the fix | before | after | class | evidence after the fix (6.12.120 / 7.2.8) |
|---|---|---|---|---|---|---|---|---|
| BPFix kernel-selftest-async-stack-depth-async-call-root-check-tc-21513dda | 3 | `(none: pipeline)` | `(none)` | 0 | LOADED | LOADED | zero cost (pipeline) | no directive: unaffected (byte-identical) |
| BPFix kernel-selftest-async-stack-depth-pseudo-call-check-tc-320d654d | 2 | `(none: pipeline)` | `(none)` | 0 | LOADED | LOADED | zero cost (pipeline) | no directive: unaffected (byte-identical) |
| c21-O0 st__connect_force_port4.bpf.o getsockname4 | 2 | `(none: pipeline)` | `(none)` | 0 | LOADED | LOADED | zero cost (pipeline) | no directive: unaffected (byte-identical) |
| c21-O0 st__connect_force_port6.bpf.o getsockname6 | 2 | `(none: pipeline)` | `(none)` | 0 | LOADED | LOADED | zero cost (pipeline) | no directive: unaffected (byte-identical) |
| c21-O0 st__test_tc_dtime.bpf.o egress_fwdns_prio100 | 6 | `REJECTED (clamp did not satisfy the verifier at th)` | `clamp(ptr:391:0:560;ptr:393:0:560;ptr:421:0:280;ptr:423:0:280)` | - (all 4 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 168, 'dtimes': 56} |
| c21-O0 st__test_tc_dtime.bpf.o egress_fwdns_prio101 | 6 | `REJECTED (clamp did not satisfy the verifier at th)` | `clamp(ptr:432:0:280;ptr:434:0:280;ptr:462:0:560;ptr:464:0:560)` | - (all 4 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 208} |
| c21-O0 st__test_tc_dtime.bpf.o egress_host | 6 | `REJECTED (clamp did not satisfy the verifier at th)` | `clamp(ptr:431:0:560;ptr:433:0:560;ptr:461:0:280;ptr:463:0:280)` | - (all 4 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 224} |
| c21-O0 st__test_tc_dtime.bpf.o ingress_fwdns_prio100 | 5 | `REJECTED (clamp did not satisfy the verifier at th)` | `clamp(ptr:388:0:280;ptr:390:0:280)` | - (all 2 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 56} |
| c21-O0 st__test_tc_dtime.bpf.o ingress_fwdns_prio101 | 8 | `REJECTED (clamp did not satisfy the verifier at th)` | `clamp(ptr:476:0:280;ptr:478:0:280;ptr:506:0:560;ptr:508:0:560)` | - (all 4 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 208} |
| c21-O0 st__test_tc_dtime.bpf.o ingress_host | 5 | `REJECTED (clamp did not satisfy the verifier at th)` | `clamp(ptr:388:0:560;ptr:390:0:560;ptr:418:0:280;ptr:420:0:280)` | - (all 4 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 224} |
| c21-Oz st__test_tcp_custom_syncookie.bpf.o tcp_custom_syncookie | 5 | `clamp(size:316:1:15:0;size:331:1:15:0;ptr:332:0:6)` | `clamp(size:316:1:15:0;size:331:1:15:0;ptr:332:0:6)` | 2 | LOADED | LOADED | guard | **certified** by 7.2.8 (K = 0, controls (i)/(ii) rejected) |
| gcc-O1 st__setget_sockopt.bpf.o skops_sockopt | 10 | `REJECTED (scalar clamp did not satisfy the verifie)` | `clamp(size:332:1:715:0;size:341:0:715:0;size:469:1:715:0;size:483:1:715:0;size:367:1:715:0;size:378:0:715:0;size:181:1:715:0;size:190:0:715:0)` | - (all 8 items applied nowhere) | REJECTED | LOADED | guard | no oracle; sock_ops has no BPF_PROG_TEST_RUN (-524): not testable |
| gcc-O1 st__test_tc_dtime.bpf.o egress_fwdns_prio100 | 4 | `REJECTED (scalar clamp did not satisfy the verifie)` | `clamp(size:112:1:563:0;ptr:113:0:556;ptr:115:0:560;size:138:1:563:0;ptr:139:0:276;ptr:141:0:560)` | - (all 6 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 168, 'dtimes': 56} |
| gcc-O1 st__test_tc_dtime.bpf.o egress_fwdns_prio101 | 4 | `REJECTED (scalar clamp did not satisfy the verifie)` | `clamp(size:131:1:563:0;ptr:132:0:556;ptr:134:0:560;size:157:1:563:0;ptr:158:0:276;ptr:160:0:560)` | - (all 6 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 208} |
| gcc-O1 st__test_tc_dtime.bpf.o egress_host | 4 | `REJECTED (scalar clamp did not satisfy the verifie)` | `clamp(size:130:1:563:0;ptr:131:0:556;ptr:133:0:560;size:156:1:563:0;ptr:157:0:276;ptr:159:0:560)` | - (all 6 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 224} |
| gcc-O1 st__test_tc_dtime.bpf.o ingress_fwdns_prio100 | 3 | `REJECTED (scalar clamp did not satisfy the verifie)` | `clamp(size:110:1:563:0;ptr:111:0:556;ptr:113:0:560)` | - (all 3 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 56} |
| gcc-O1 st__test_tc_dtime.bpf.o ingress_fwdns_prio101 | 4 | `REJECTED (scalar clamp did not satisfy the verifie)` | `clamp(size:161:1:563:0;ptr:162:0:556;ptr:164:0:560;size:187:1:563:0;ptr:188:0:276;ptr:190:0:560)` | - (all 6 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 208} |
| gcc-O1 st__test_tc_dtime.bpf.o ingress_host | 4 | `REJECTED (scalar clamp did not satisfy the verifie)` | `clamp(size:109:1:563:0;ptr:110:0:556;ptr:112:0:560;size:135:1:563:0;ptr:136:0:276;ptr:138:0:560)` | - (all 6 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 224} |
| gcc-O2 bcc__softirqs.bpf.o softirq_exit | 2 | `REJECTED (scalar clamp did not satisfy the verifie)` | `clamp(size:89:0:959:0)` | - (all 1 items applied nowhere) | REJECTED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 19 of 19 inputs, reaching {'counts': 10, 'time': 10} |
| gcc-O2 bcc__softirqs.bpf.o softirq_exit_btf | 2 | `REJECTED (scalar clamp did not satisfy the verifie)` | `clamp(size:89:0:959:0)` | - (all 1 items applied nowhere) | REJECTED | LOADED | guard | no oracle; tp_btf has no test run; bytes of main and subprogram identical to `softirq_exit` (raw_tp), which is equal on 19 of 19 |
| gcc-O2 st__setget_sockopt.bpf.o skops_sockopt | 10 | `REJECTED (scalar clamp did not satisfy the verifie)` | `clamp(size:331:1:715:0;size:453:1:715:0;size:358:1:715:0;size:186:1:715:0)` | - (all 4 items applied nowhere) | REJECTED | LOADED | guard | no oracle; sock_ops has no BPF_PROG_TEST_RUN (-524): not testable |
| gcc-O2 st__test_tc_dtime.bpf.o egress_fwdns_prio100 | 2 | `clamp(size:45:0:563:0;ptr:46:0:548;ptr:48:0:560;size:31:0:563:0;ptr:32:0:268;ptr:34:0:560)` | `clamp(size:45:0:563:0;ptr:46:0:548;ptr:48:0:560;size:31:0:563:0;ptr:32:0:268;ptr:34:0:560)` | 2 | LOADED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 168, 'dtimes': 56} |
| gcc-O2 st__test_tc_dtime.bpf.o ingress_fwdns_prio100 | 2 | `clamp(size:27:1:563:0;ptr:28:0:556;ptr:30:0:560)` | `clamp(size:27:1:563:0;ptr:28:0:556;ptr:30:0:560)` | 1 | LOADED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 56} |
| gcc-O2 st__test_tc_dtime.bpf.o ingress_host | 2 | `clamp(size:32:0:563:0;ptr:33:0:540;ptr:35:0:560;size:45:0:563:0;ptr:46:0:260;ptr:48:0:560)` | `clamp(size:32:0:563:0;ptr:33:0:540;ptr:35:0:560;size:45:0:563:0;ptr:46:0:260;ptr:48:0:560)` | 2 | LOADED | LOADED | guard | no oracle (7.2.8 rejects the original); equal to the reference build on 504 of 504 inputs, reaching {'errs': 224} |
| gcc-Os st__setget_sockopt.bpf.o skops_sockopt | 10 | `REJECTED (scalar clamp did not satisfy the verifie)` | `clamp(size:312:1:715:0;size:431:1:715:0;size:340:1:715:0;size:173:1:715:0)` | - (all 4 items applied nowhere) | REJECTED | LOADED | guard | no oracle; sock_ops has no BPF_PROG_TEST_RUN (-524): not testable |
| c21-Oz test_tcp_custom_syncookie.bpf.o tcp_custom_syncookie (build of the 7.2.8 corpus) | 5 | `clamp(size:318:1:15:0;size:333:1:15:0;ptr:334:0:6)` | `clamp(size:318:1:15:0;size:333:1:15:0;ptr:334:0:6)` | 2 | LOADED | LOADED | guard | **certified** by 7.2.8 (K = 0, controls (i)/(ii) rejected) |
| version-induced corpus entry 104 | 2 | `(none: pipeline)` | `(none)` | 0 | LOADED | LOADED | zero cost (pipeline) | no directive: unaffected (byte-identical) |

* 5 repairs loaded before the fix with guards in the wrong function (`tcp_custom_syncookie` c21-Oz from both corpora,
  `test_tc_dtime` gcc-O2 `egress_fwdns_prio100`, `ingress_fwdns_prio100`, `ingress_host`): 9 spurious guards. After the fix the loop
  finds the same directive strings; the lowered programs are 4-5 instructions shorter.
* 17 programs the loop rejected before now load (all guards, all from the compiler matrix: `test_tc_dtime` c21-O0 x6 and gcc-O1 x6,
  `setget_sockopt skops_sockopt` gcc-O1/O2/Os, `bcc softirqs softirq_exit{,_btf}` gcc-O2). Before the fix their indices were
  looked up as local numbers, matched nothing, and the ladder ran out.
* No narrowing and no `remat` repair is in a multi-function program.

## 3. Certificates for the multi-function guard repairs (newer verifier as analyser)

All 22 guard repairs of programs with more than one function, after the fix. The 7.2.8 verifier accepts the original of only the two
syncookie builds; the other 20 are rejected by it too ("math between map_value pointer and register with unbounded min value is not
allowed" / "R2 unbounded memory access"), so they have no analyser. `tcp_custom_syncookie` is certified after the fix, both builds:
the poisoned variant loads on 7.2.8 (29,258 and 29,264 instructions processed), headroom K = 0, control (i) (bounds forced to 0) is
rejected, control (ii) (bounds tightened by K+1) is rejected while its benign variant loads, the poisoned program is exactly the
benign one plus the poison pairs, and the original is byte-identical on both kernels. The build before the fix with the same
directive strings is refused (poisoned variant rejected after 675 / 1,999 instructions, `R0 invalid mem access 'scalar'`): the
refusal was caused by the spurious guards. The old-kernel half holds for all 22: the benign variant loads on 6.12.120 22/22 and
6.12.120 rejects the poisoned variant 22/22.

| object (config) : program | directive (after the fix) | 7.2.8 accepts original | benign loads 6.12.120 | 6.12.120 rejects poisoned | **certified** (7.2.8 accepts poisoned) | headroom K | ctl (i) rejected | ctl (ii) rejected | poison = benign + pair | benign bytes equal 7.2.8 / 6.12 | orig fp_exact equal | test runs 6.12 (ret) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| c21-O0 st__test_tc_dtime.bpf.o : egress_fwdns_prio100 | `clamp(ptr:391:0:560;ptr:393:0:560;ptr:421:0:280;ptr:423:0:280)` | no | yes | yes | no oracle | - | - | - | - | - | - | 0,0,-22,0,0,0 |
| c21-O0 st__test_tc_dtime.bpf.o : egress_fwdns_prio101 | `clamp(ptr:432:0:280;ptr:434:0:280;ptr:462:0:560;ptr:464:0:560)` | no | yes | yes | no oracle | - | - | - | - | - | - | 2,2,-22,2,2,2 |
| c21-O0 st__test_tc_dtime.bpf.o : egress_host | `clamp(ptr:431:0:560;ptr:433:0:560;ptr:461:0:280;ptr:463:0:280)` | no | yes | yes | no oracle | - | - | - | - | - | - | 0,0,-22,0,0,0 |
| c21-O0 st__test_tc_dtime.bpf.o : ingress_fwdns_prio100 | `clamp(ptr:388:0:280;ptr:390:0:280)` | no | yes | yes | no oracle | - | - | - | - | - | - | 0,0,-22,0,0,0 |
| c21-O0 st__test_tc_dtime.bpf.o : ingress_fwdns_prio101 | `clamp(ptr:476:0:280;ptr:478:0:280;ptr:506:0:560;ptr:508:0:560)` | no | yes | yes | no oracle | - | - | - | - | - | - | 2,2,-22,2,2,2 |
| c21-O0 st__test_tc_dtime.bpf.o : ingress_host | `clamp(ptr:388:0:560;ptr:390:0:560;ptr:418:0:280;ptr:420:0:280)` | no | yes | yes | no oracle | - | - | - | - | - | - | 0,0,-22,0,0,0 |
| c21-Oz st__test_tcp_custom_syncookie.bpf.o : tcp_custom_syncookie | `clamp(size:316:1:15:0;size:331:1:15:0;ptr:332:0:6)` | yes | yes | yes | **yes** | 0 | yes | yes | yes | yes | yes | 0,0,-22,0,0,0 |
| gcc-O1 st__setget_sockopt.bpf.o : skops_sockopt | `clamp(size:332:1:715:0;size:341:0:715:0;size:469:1:715:0;size:483:1:715:0;size:367:1:715:0;size:378:0:715:0;size:181:1:715:0;size:190:0:715:0)` | no | yes | yes | no oracle | - | - | - | - | - | - | -524,-524,-524,-524,-524,-524 |
| gcc-O1 st__test_tc_dtime.bpf.o : egress_fwdns_prio100 | `clamp(size:112:1:563:0;ptr:113:0:556;ptr:115:0:560;size:138:1:563:0;ptr:139:0:276;ptr:141:0:560)` | no | yes | yes | no oracle | - | - | - | - | - | - | 0,0,-22,0,0,0 |
| gcc-O1 st__test_tc_dtime.bpf.o : egress_fwdns_prio101 | `clamp(size:131:1:563:0;ptr:132:0:556;ptr:134:0:560;size:157:1:563:0;ptr:158:0:276;ptr:160:0:560)` | no | yes | yes | no oracle | - | - | - | - | - | - | 2,2,-22,2,2,2 |
| gcc-O1 st__test_tc_dtime.bpf.o : egress_host | `clamp(size:130:1:563:0;ptr:131:0:556;ptr:133:0:560;size:156:1:563:0;ptr:157:0:276;ptr:159:0:560)` | no | yes | yes | no oracle | - | - | - | - | - | - | 0,0,-22,0,0,0 |
| gcc-O1 st__test_tc_dtime.bpf.o : ingress_fwdns_prio100 | `clamp(size:110:1:563:0;ptr:111:0:556;ptr:113:0:560)` | no | yes | yes | no oracle | - | - | - | - | - | - | 0,0,-22,0,0,0 |
| gcc-O1 st__test_tc_dtime.bpf.o : ingress_fwdns_prio101 | `clamp(size:161:1:563:0;ptr:162:0:556;ptr:164:0:560;size:187:1:563:0;ptr:188:0:276;ptr:190:0:560)` | no | yes | yes | no oracle | - | - | - | - | - | - | 2,2,-22,2,2,2 |
| gcc-O1 st__test_tc_dtime.bpf.o : ingress_host | `clamp(size:109:1:563:0;ptr:110:0:556;ptr:112:0:560;size:135:1:563:0;ptr:136:0:276;ptr:138:0:560)` | no | yes | yes | no oracle | - | - | - | - | - | - | 0,0,-22,0,0,0 |
| gcc-O2 bcc__softirqs.bpf.o : softirq_exit | `clamp(size:89:0:959:0)` | no | yes | yes | no oracle | - | - | - | - | - | - | -22,-22,-22,-22,-22,-22 |
| gcc-O2 bcc__softirqs.bpf.o : softirq_exit_btf | `clamp(size:89:0:959:0)` | no | yes | yes | no oracle | - | - | - | - | - | - | -14,-14,-14,-14,-14,-14 |
| gcc-O2 st__setget_sockopt.bpf.o : skops_sockopt | `clamp(size:331:1:715:0;size:453:1:715:0;size:358:1:715:0;size:186:1:715:0)` | no | yes | yes | no oracle | - | - | - | - | - | - | -524,-524,-524,-524,-524,-524 |
| gcc-O2 st__test_tc_dtime.bpf.o : egress_fwdns_prio100 | `clamp(size:45:0:563:0;ptr:46:0:548;ptr:48:0:560;size:31:0:563:0;ptr:32:0:268;ptr:34:0:560)` | no | yes | yes | no oracle | - | - | - | - | - | - | 0,0,-22,0,0,0 |
| gcc-O2 st__test_tc_dtime.bpf.o : ingress_fwdns_prio100 | `clamp(size:27:1:563:0;ptr:28:0:556;ptr:30:0:560)` | no | yes | yes | no oracle | - | - | - | - | - | - | 0,0,-22,0,0,0 |
| gcc-O2 st__test_tc_dtime.bpf.o : ingress_host | `clamp(size:32:0:563:0;ptr:33:0:540;ptr:35:0:560;size:45:0:563:0;ptr:46:0:260;ptr:48:0:560)` | no | yes | yes | no oracle | - | - | - | - | - | - | 0,0,-22,0,0,0 |
| gcc-Os st__setget_sockopt.bpf.o : skops_sockopt | `clamp(size:312:1:715:0;size:431:1:715:0;size:340:1:715:0;size:173:1:715:0)` | no | yes | yes | no oracle | - | - | - | - | - | - | -524,-524,-524,-524,-524,-524 |
| c21-Oz st__test_tcp_custom_syncookie.bpf.o : tcp_custom_syncookie (build of the 7.2.8 corpus) | `clamp(size:318:1:15:0;size:333:1:15:0;ptr:334:0:6)` | yes | yes | yes | **yes** | 0 | yes | yes | yes | yes | yes | 0,0,-22,0,0,0 |

## 4. Repairs without an analyser: comparison with the reference build

Method: the repaired program is loaded as the loop loads it and test-run with `BPF_PROG_TEST_RUN` on the same inputs as the
reference build of the same source (clang-21 -O2, accepted by stock 6.12.120). `test_tc_dtime` (tc) gets 504 inputs: Ethernet +
IPv4/IPv6 + TCP/UDP packets from the test's namespace addresses, for every value of the `.bss` variable `test` (0..12 and
0xffffffff, preset before every run), `skb->tstamp` in {0, the three magic values}, plus non-test packets. `softirqs softirq_exit`
(raw_tp) gets 19 inputs. Compared per input: return value, `ctx_out` and every `.bss` variable after the run, each object read in
its own layout (gcc orders `.bss` in reverse, clang in source order). An input *reaches* a guarded variable when the run changed it.

| repaired program (6.12.120; "before the fix" = built by the unfixed tree) | inputs | equal to the reference build (retval, ctx_out, every .bss variable) | inputs reaching a guarded variable (per variable) | of those equal | differences |
|---|---|---|---|---|---|
| c21-O0 st__test_tc_dtime.bpf.o__egress_fwdns_prio100 | 504 | 504 | {'errs': 168, 'dtimes': 56} | {'errs': 168, 'dtimes': 56} | none |
| c21-O0 st__test_tc_dtime.bpf.o__egress_fwdns_prio101 | 504 | 504 | {'errs': 208} | {'errs': 208} | none |
| c21-O0 st__test_tc_dtime.bpf.o__egress_host | 504 | 504 | {'errs': 224} | {'errs': 224} | none |
| c21-O0 st__test_tc_dtime.bpf.o__ingress_fwdns_prio100 | 504 | 504 | {'errs': 56} | {'errs': 56} | none |
| c21-O0 st__test_tc_dtime.bpf.o__ingress_fwdns_prio101 | 504 | 504 | {'errs': 208} | {'errs': 208} | none |
| c21-O0 st__test_tc_dtime.bpf.o__ingress_host | 504 | 504 | {'errs': 224} | {'errs': 224} | none |
| gcc-O1 st__test_tc_dtime.bpf.o__egress_fwdns_prio100 | 504 | 504 | {'errs': 168, 'dtimes': 56} | {'errs': 168, 'dtimes': 56} | none |
| gcc-O1 st__test_tc_dtime.bpf.o__egress_fwdns_prio101 | 504 | 504 | {'errs': 208} | {'errs': 208} | none |
| gcc-O1 st__test_tc_dtime.bpf.o__egress_host | 504 | 504 | {'errs': 224} | {'errs': 224} | none |
| gcc-O1 st__test_tc_dtime.bpf.o__ingress_fwdns_prio100 | 504 | 504 | {'errs': 56} | {'errs': 56} | none |
| gcc-O1 st__test_tc_dtime.bpf.o__ingress_fwdns_prio101 | 504 | 504 | {'errs': 208} | {'errs': 208} | none |
| gcc-O1 st__test_tc_dtime.bpf.o__ingress_host | 504 | 504 | {'errs': 224} | {'errs': 224} | none |
| gcc-O2 bcc__softirqs.bpf.o__softirq_exit | 19 | 19 | {'counts': 10, 'time': 10} | {'counts': 10, 'time': 10} | none |
| gcc-O2 st__test_tc_dtime.bpf.o__egress_fwdns_prio100 | 504 | 504 | {'errs': 168, 'dtimes': 56} | {'errs': 168, 'dtimes': 56} | none |
| gcc-O2 st__test_tc_dtime.bpf.o__ingress_fwdns_prio100 | 504 | 504 | {'errs': 56} | {'errs': 56} | none |
| gcc-O2 st__test_tc_dtime.bpf.o__ingress_host | 504 | 504 | {'errs': 224} | {'errs': 224} | none |
| before the fix: gcc-O2 st__test_tc_dtime.bpf.o__egress_fwdns_prio100 | 504 | 392 | {'errs': 84, 'dtimes': 28} | {'errs': 84, 'dtimes': 28} | {'ret': 112} |
| before the fix: gcc-O2 st__test_tc_dtime.bpf.o__ingress_fwdns_prio100 | 504 | 504 | {'errs': 56} | {'errs': 56} | none |
| before the fix: gcc-O2 st__test_tc_dtime.bpf.o__ingress_host | 504 | 392 | {'errs': 112} | {'errs': 112} | {'bss': 112} |

* After the fix: 16 of 16 testable repairs equal the reference build on every input. Inputs reaching guarded variables: `errs`
  56-224 per program; `dtimes` 56 in the three `egress_fwdns_prio100` builds and 0 elsewhere, because those increments need
  `skb->tstamp_type` = MONOTONIC, which `BPF_PROG_TEST_RUN` cannot set. The guard items on `dtimes` in `egress_fwdns_prio101`,
  `egress_host`, `ingress_fwdns_prio101`, `ingress_host` are therefore reached by no input; for them only the static argument
  holds (the bound is the room of the whole 564-byte `.bss` object, valid offsets are <= 276): an inference, not a measurement.
* Before the fix (gcc-O2, the 3 that loaded): 2 of 3 differ from the reference build on 112 of 504 inputs. The spurious guards in
  `skb_get_type` fire on valid test traffic.
* Not testable: `setget_sockopt skops_sockopt` x3 (sock_ops has no `BPF_PROG_TEST_RUN`: the bound is the room of the 716-byte
  object; that `i < ARRAY_SIZE` keeps every valid offset inside is a reading of the source). `softirq_exit_btf` (tp_btf, no test run):
  main function and subprogram are byte-identical to those of `softirq_exit`, which is equal on 19/19.
* Six of these repairs have guards in functions with 2-3 call sites; the bound is the room of the whole `.bss` object, the same at
  every site, and the comparison covers the sites the inputs reach.

Not re-measured: 6.6.163 (the 6.6 loop results contain no multi-function guard repair; the syncookie test does not load there:
unknown kfunc); the 7.2.8 runs of the earlier tree, which has the same code.


## 6. The repository tree (the number source for the loop results)

The same inputs run with the repository tree's repair driver: the fixed build above together with the optional-pass series, the
frame-reach analysis of the core, the rule that a guard whose bound comes from the failing path of a function entered through
several call paths is reported as narrowing, and proof transfer that reads the newer verifier's ranges in the main function only.
Jobs: 689 on 6.12.120 (the 418 compiler-matrix instances the repository tree's default pipeline leaves, the 235 BPFix cases, the 36
object files of the original programs), the 36 object files on 6.6.163, and the version-induced lists with the certificate pipeline
on both kernels (`../../certify/`). Class 1 and 2 verdicts: `../../results/repository_tree.md`.

| count | merged tree (sections 1 to 5) | repository tree |
|---|---|---|
| compiler matrix: loop loads beyond the default pipeline, guard / narrowed | 26 / 19 | 17 / 30 |
| compiler matrix, class 3 (not repaired by classes 1 and 2): guard / narrowed | 21 / 19 | **12 / 30** |
| class 3, genuine outside -O0: guard / narrowed | 15 / 19 | 9 / 26 |
| class 3, genuine at -O0: guard / narrowed | 6 / 0 | 3 / 4 |
| distinct programs repaired by classes 1+2+3 (all rejections / genuine) | 208 / 205 | 208 / 205 |
| BPFix: guards / narrowings | 15 / 8 | 15 / 8 |
| version-induced corpus on 6.12: guard repairs / no-guard repairs | 52 / 24 | 52 / 24 |
| original programs on 6.12: guard / narrowing / exact `remat` | 8 / 4 / 4 | 8 / 4 / 4 |
| proof transfer: loads on 6.12 / 6.6 | 21 / 21 | 21 / 21 |
| repairs without an analyser equal to the reference build on every input | 16 of 16 | 16 of 16 (10 guards, 6 narrowings) |

Repairs of the compiler matrix whose class changed against sections 1 to 5 (same input, same directive strings except where stated):

| configuration, object, program | merged tree | repository tree | cause |
|---|---|---|---|
| c21-O0 `test_tc_dtime` `egress_fwdns_prio101`, `egress_host`, `ingress_fwdns_prio101` | guard | narrowing | the guards are in a function entered through 2 to 3 call paths and take their bound from the path that failed (the driver says so in the round line); directive strings identical |
| gcc-O1 `test_tc_dtime` `egress_fwdns_prio101`, `egress_host`, `ingress_fwdns_prio101` | guard | narrowing | same |
| gcc-O1, gcc-O2, gcc-Os `setget_sockopt` `skops_sockopt` | guard | narrowing | same |
| c21-O0 `test_parse_tcp_hdr_opt` `xdp_ingress_v6` | not loaded | narrowing `loop_counter(1445)` | the merged tree gave up ("no stack space for ePass slots: a frame address reaches code of the program, so the whole frame counts as used"); the frame-reach analysis leaves room for the counter slot |
| gcc-O1 `strobemeta_bpf_loop` `on_event` | not loaded | narrowing `loop_counter(7)` | the merged tree gave up ("combined stack of a call chain could exceed 512 bytes"); frames of the chain are now known exactly |
| c21-O0 `test_cls_redirect_dynptr` `cls_redirect` | class 1 | not loaded (loop gives up: no stack space) | the default pipeline's output (with `stack_promote`) is now too complex for the verifier and the retry without it is not repaired (see `../../results/repository_tree.md`) |
| c21-O0 `test_core_extern` `handle_sys_enter` | class 1 | not loaded (`unknown opcode 8d`) | the lifter refuses the `call` with `BPF_X` that the merged tree rewrote |
| c21-O1 `scx_panda_main` `panda_select_cpu` | falls back (left to the loop) | class 1 | frame-reach analysis |

The ten test-runnable repairs that remain guards (3 c21-O0 and 3 gcc-O1 `test_tc_dtime` programs, 3 gcc-O2 `test_tc_dtime` programs and
`softirq_exit`) and the six that are now narrowings were all run again with the helper of section 4, built against the repository
tree's driver: all 16 equal the reference build on all 504 (19 for `softirq_exit`) inputs, with the same inputs reaching the guarded
variables as in section 4. Certificates for the multi-function guard repairs: the two `test_tcp_custom_syncookie` builds are
certified, the other eleven have no analyser (7.2.8 rejects their originals) (`../../certify/results/certificates_merged.md`).
