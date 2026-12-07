# Does the 6.6.64 backport push other near-limit public programs over the limit? (stock verifier, root loader, `veristat-stock` via `lib/vrun.py`)

Programs: the 100 most expensive accepted programs of a reference set built from the 7.2.8 kernel tree's selftests and the real tools (65 objects, mostly kernel selftests, bcc, xdp-tools; the list is `sets/backport_check_programs.txt`) and the 39 distinct bytecodes of the Calico `calico_tc_skb_new_flow_entrypoint` set (`../../search/sets/bcf100u.tsv`), 139 programs, loaded one program at a time with objects of the corpus (not recompiled). The raw output is not included. Not covered: other public near-limit programs (falco, Tetragon, Datadog, scx, Tracee: no object available).

| kernel | accepted | rejected |
|---|---|---|
| 6.6.63 | 108 | 31 |
| 6.6.66 | 108 | 31 |
| 6.6.70 | 108 | 31 |
| 6.6.163 | 109 | 30 |
| 6.12.120 | 111 | 28 |

(The 31 rejected on 6.6.63 are the same programs on all three 6.6.6x/7x kernels: selftest programs that need newer kernels, kfuncs or helpers; loader failures are not complexity failures.)

## Pairwise comparison (programs accepted on both kernels)

| from | to | accepted on both | lost | gained | processed ratio median | p10 | p90 | max | programs with a different count |
|---|---|---|---|---|---|---|---|---|---|
| 6.6.63 | 6.6.66 | 108 | 0 | 0 | 1.00 | 1.00 | 1.00 | 1.00 | 0 |
| 6.6.70 | 6.6.66 | 108 | 0 | 0 | 1.00 | 1.00 | 1.00 | 1.00 | 0 |
| 6.6.63 | 6.6.70 | 108 | 0 | 0 | 1.00 | 1.00 | 1.00 | 1.00 | 0 |
| 6.6.66 | 6.6.163 | 108 | 0 | 1 | 1.00 | 0.47 | 1.00 | 1.05 | 44 |
| 6.6.63 | 6.6.163 | 108 | 0 | 1 | 1.00 | 0.47 | 1.00 | 1.05 | 44 |
| 6.6.63 | 6.12.120 | 108 | 0 | 3 | 1.00 | 0.60 | 1.00 | 1.57 | 54 |

The reading (measured): the backport (6.6.64..6.6.69, and again in 6.6.140+) changes **nothing** for these programs: the 6.6.63, 6.6.66 and 6.6.70 columns are identical program by program (108 of 108, 0 instructions apart), no program is lost or gained.
So in this set tracexec is the only program that the backport pushes over the limit; it is not one of many near-limit programs that tip over together. (Inferred, not tested here: the commit is about precision tracking of stack spills/fills made through pointers other than r10, which only matters for programs that hand
stack buffers to callees or callbacks, as tracexec does; the programs of this set that change between kernels change for other reasons: 6.6.163 contains later verifier backports (the public account names verifier performance backports in 6.6.140; they were not checked commit by commit), and 6.12.120 is a different verifier.)

## Largest changes 6.6.66 -> 6.6.163 and 6.6.63 -> 6.12.120

| object | program | 6.6.63 | 6.6.66 | 6.6.70 | 6.6.163 | 6.12.120 |
|---|---|---|---|---|---|---|
| calico__clang-15_-O1_felix_bin_bpf_to_hep_fib_de | calico_tc_skb_new_flow_entry | 60,960 | 60,960 | 60,960 | 22,443 | 31,974 |
| calico__clang-16_-O1_felix_bin_bpf_to_hep_fib_de | calico_tc_skb_new_flow_entry | 72,333 | 72,333 | 72,333 | 33,369 | 40,676 |
| calico__clang-16_-O1_felix_bin_bpf_to_hep_fib_de | calico_tc_skb_new_flow_entry | 88,307 | 88,307 | 88,307 | 38,741 | 61,817 |
| calico__clang-16_-O1_test_to_hep_fib_debug_co-re | calico_tc_skb_new_flow_entry | 79,839 | 79,839 | 79,839 | 36,954 | 58,868 |
| calico__clang-16_-O1_test_to_nat_fib_debug_co-re | calico_tc_skb_new_flow_entry | 81,873 | 81,873 | 81,873 | 36,656 | 58,574 |
| calico__clang-17_-O1_felix_bin_bpf_to_hep_fib_de | calico_tc_skb_new_flow_entry | 72,719 | 72,719 | 72,719 | 33,530 | 41,800 |
| calico__clang-17_-O1_felix_bin_bpf_to_hep_fib_de | calico_tc_skb_new_flow_entry | 78,364 | 78,364 | 78,364 | 37,881 | 60,821 |
| calico__clang-17_-O1_test_to_hep_fib_debug_co-re | calico_tc_skb_new_flow_entry | 81,024 | 81,024 | 81,024 | 37,262 | 59,869 |
| calico__clang-17_-O1_test_to_nat_fib_debug_co-re | calico_tc_skb_new_flow_entry | 82,422 | 82,422 | 82,422 | 36,986 | 59,418 |
| st__pyperf180.bpf.o | on_event | 101,860 | 101,860 | 101,860 | 101,860 | 125,518 |
