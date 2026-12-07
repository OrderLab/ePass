# Complexity rejections on Linux 6.12.120 and what the searches do with them

BCF: **0 rows** (0 `too large`, 0 `8193 jumps` among the 3,496 rejections of the 10,358 programs; on 7.2.8 there were 30 rows / 8 distinct bytecodes).

## Compiler matrix (complexity rows): 28 rows, 25 distinct bytecodes

| outcome | rows | distinct bytecodes |
|---|---|---|
| still rejected | 11 | 11 |
| fixed by flips | 8 | 5 |
| accepted by the ePass re-codegen alone | 4 | 4 |
| not a complexity rejection | 4 | 4 |
| fixed by forget | 1 | 1 |

| row | bytecode of | object | program | stock 6.12 message | outcome | by | accepted insns | orig | baseline |
|---|---|---|---|---|---|---|---|---|---|
| cx00 | cx00 | c21-O0/epbt__test_asm_easy.bpf.o | prog | c21-O0: The sequence of 8193 jumps is too complex. | accepted by the ePass re-codegen alone |  | 11298 | 294945 | 11298 |
| cx01 | cx01 | c21-O0/st__loop6.bpf.o | trace_virtqueue_add_sgs | c21-O0: The sequence of 8193 jumps is too complex. | accepted by the ePass re-codegen alone |  | 10839 | 281343 | 10839 |
| cx02 | cx02 | c21-O0/st__test_cls_redirect_dynptr.bpf.o | cls_redirect | c21-O0: The sequence of 8193 jumps is too complex. | still rejected | entry-function-only search: no candidate |  | 77674 | 74230 |
| cx03 | cx03 | c21-O0/st__test_cls_redirect_subprogs.bpf.o | cls_redirect | c21-O0: The sequence of 8193 jumps is too complex. | still rejected | entry-function-only search: no candidate |  | 314740 | 288202 |
| cx04 | cx04 | c21-O1/st__pyperf600_nounroll.bpf.o | on_event | c21-O1: The sequence of 8193 jumps is too complex. | fixed by flips | flips | 514029 | 104244 | 115942 |
| cx05 | cx05 | c21-O1/st__strobemeta.bpf.o | on_event | c21-O1: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| cx06 | cx06 | c21-O1/xdptools__xdp-trafficgen_xdp_trafficgen.bpf.o | xdp_redirect_update_port | c21-O1: 38: (16) if w2 == 0xffff goto pc-5 BPF program is to | accepted by the ePass re-codegen alone | (flips/forget then lower it to 95) | 98 | 1000001 | 98 |
| cx07 | cx07 | gcc-O2/epbt__loop2.bpf.o | prog | gcc-O2: The sequence of 8193 jumps is too complex. | fixed by flips | flips | 68804 | 44037 | 46085 |
| cx08 | cx07 | gcc-O2/eptp__loop2.bpf.o | prog | gcc-O2: The sequence of 8193 jumps is too complex. | fixed by flips | flips | 68804 | 44037 | 46085 |
| cx09 | cx09 | gcc-O2/st__bpf_iter_unix.bpf.o | dump_unix | gcc-O2: The sequence of 8193 jumps is too complex. | not a complexity rejection | func 'bpf_iter_unix' arg0 has btf_id 11079 ty |  | 110535 | 124878 |
| cx10 | cx10 | gcc-O2/st__cpumask_success.bpf.o | test_global_mask_nested_deep_rcu | gcc-O2: The sequence of 8193 jumps is too complex. | still rejected | entry-function-only search: no candidate |  | 65534 | 164 |
| cx11 | cx11 | gcc-O2/st__pyperf100.bpf.o | on_event | gcc-O2: insn 8623 cannot be patched due to 16-bit range | not a complexity rejection | insn 8623 cannot be patched due to 16-bit ran (accepted after the ePass re-codegen: 59591 insns processed) |  | 58833 | 59591 |
| cx12 | cx12 | gcc-O2/st__pyperf180.bpf.o | on_event | gcc-O2: insn 38057 cannot be patched due to 16-bit range | not a complexity rejection | insn 38057 cannot be patched due to 16-bit ra (accepted after the ePass re-codegen: 103551 insns processed) |  | 116175 | 103551 |
| cx13 | cx13 | gcc-O2/st__strncmp_bench.bpf.o | strncmp_no_helper | gcc-O2: The sequence of 8193 jumps is too complex. | still rejected |  |  | 30727 | 28929 |
| cx14 | cx14 | gcc-O2/st__strobemeta.bpf.o | on_event | gcc-O2: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| cx15 | cx15 | gcc-O2/st__strobemeta_nounroll1.bpf.o | on_event | gcc-O2: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 58627 |
| cx16 | cx16 | gcc-O2/st__strobemeta_nounroll2.bpf.o | on_event | gcc-O2: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 136063 |
| cx17 | cx17 | c21-Oz/st__pyperf600_nounroll.bpf.o | on_event | c21-Oz: The sequence of 8193 jumps is too complex. | fixed by flips | flips | 684661 | 99595 | 112474 |
| cx18 | cx18 | gcc-O1/epbt__loop2.bpf.o | prog | gcc-O1: The sequence of 8193 jumps is too complex. | fixed by flips | flips | 67533 | 44037 | 45061 |
| cx19 | cx18 | gcc-O1/eptp__loop2.bpf.o | prog | gcc-O1: The sequence of 8193 jumps is too complex. | fixed by flips | flips | 67533 | 44037 | 45061 |
| cx20 | cx20 | gcc-O1/st__bpf_iter_unix.bpf.o | dump_unix | gcc-O1: The sequence of 8193 jumps is too complex. | not a complexity rejection | func 'bpf_iter_unix' arg0 has btf_id 11079 ty |  | 93389 | 98307 |
| cx21 | cx21 | gcc-O1/st__strobemeta_bpf_loop.bpf.o | on_event | gcc-O1: BPF program is too large. Processed 1000001 insn | fixed by forget | forget | 89522 | 1000001 | 1000001 |
| cx22 | cx22 | gcc-Os/epbt__loop2.bpf.o | prog | gcc-Os: The sequence of 8193 jumps is too complex. | fixed by flips | flips | 90018 | 65543 | 57349 |
| cx23 | cx22 | gcc-Os/eptp__loop2.bpf.o | prog | gcc-Os: The sequence of 8193 jumps is too complex. | fixed by flips | flips | 90018 | 65543 | 57349 |
| cx24 | cx24 | gcc-Os/st__cpumask_success.bpf.o | test_global_mask_nested_deep_array_rcu | gcc-Os: The sequence of 8193 jumps is too complex. | still rejected | entry-function-only search: no candidate |  | 135138 | 159705 |
| cx25 | cx25 | gcc-Os/st__pyperf600_nounroll.bpf.o | on_event | gcc-Os: The sequence of 8193 jumps is too complex. | accepted by the ePass re-codegen alone | (flips/forget then lower it to 385803) | 780643 | 107714 | 780643 |
| cx26 | cx26 | gcc-Os/xdptools__xdp-forward_xdp_forward.bpf.o | xdp_fwd_fib_direct | gcc-Os: The sequence of 8193 jumps is too complex. | still rejected |  |  | 35519 | 27339 |
| cx27 | cx27 | gcc-Os/xdptools__xdp-forward_xdp_forward.bpf.o | xdp_fwd_fib_full | gcc-Os: The sequence of 8193 jumps is too complex. | still rejected |  |  | 35519 | 27339 |

## original evaluation programs: 45 rows, 18 distinct bytecodes

| outcome | rows | distinct bytecodes |
|---|---|---|
| still rejected | 45 | 18 |

| row | bytecode of | object | program | stock 6.12 message | outcome | by | accepted insns | orig | baseline |
|---|---|---|---|---|---|---|---|---|---|
| old00 | old00 | bpftests__complex.v3.o | prog | complex: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old01 | old01 | bpftests__complex.v4.o | prog | complex: 64: (2d) if r5 > r1 goto pc+11 BPF program is too l | still rejected |  |  | 1000001 | 1000001 |
| old02 | old02 | custom__complex.v3.o | collect_ips_prog | complex: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old03 | old03 | custom__complex.v4.o | collect_ips_prog | complex: 64: (2d) if r5 > r1 goto pc+11 BPF program is too l | still rejected |  |  | 1000001 | 1000001 |
| old04 | old04 | custom__complex3.v3.o | collect_ips_prog | complex3: infinite loop detected at insn 52 | still rejected |  |  | 46 | 45 |
| old05 | old05 | custom__complex3.v4.o | collect_ips_prog | complex3: infinite loop detected at insn 52 | still rejected |  |  | 46 | 45 |
| old06 | old06 | custom__loop1.v3.o | prog | loop1: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old07 | old06 | custom__loop1.v4.o | prog | loop1: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old08 | old00 | evaluation__counter_complex.v3.o | prog | complex: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old09 | old01 | evaluation__counter_complex.v4.o | prog | complex: 64: (2d) if r5 > r1 goto pc+11 BPF program is too l | still rejected |  |  | 1000001 | 1000001 |
| old10 | old10 | rejected__complex.c17v1.o | collect_ips_prog | complex: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old11 | old11 | rejected__complex.c17v2.o | collect_ips_prog | complex: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old12 | old12 | rejected__complex.c17v3.o | collect_ips_prog | complex: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old13 | old13 | rejected__complex.c18v1.o | collect_ips_prog | complex: 68: (15) if r4 == 0xd goto pc+9 BPF program is too  | still rejected |  |  | 1000001 | 1000001 |
| old14 | old14 | rejected__complex.c18v2.o | collect_ips_prog | complex: 65: (2d) if r5 > r1 goto pc+11 BPF program is too l | still rejected |  |  | 1000001 | 1000001 |
| old15 | old02 | rejected__complex.c18v3.o | collect_ips_prog | complex: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old16 | old03 | rejected__complex.c18v4.o | collect_ips_prog | complex: 64: (2d) if r5 > r1 goto pc+11 BPF program is too l | still rejected |  |  | 1000001 | 1000001 |
| old17 | old13 | rejected__complex.c19v1.o | collect_ips_prog | complex: 68: (15) if r4 == 0xd goto pc+9 BPF program is too  | still rejected |  |  | 1000001 | 1000001 |
| old18 | old14 | rejected__complex.c19v2.o | collect_ips_prog | complex: 65: (2d) if r5 > r1 goto pc+11 BPF program is too l | still rejected |  |  | 1000001 | 1000001 |
| old19 | old02 | rejected__complex.c19v3.o | collect_ips_prog | complex: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old20 | old03 | rejected__complex.c19v4.o | collect_ips_prog | complex: 64: (2d) if r5 > r1 goto pc+11 BPF program is too l | still rejected |  |  | 1000001 | 1000001 |
| old21 | old13 | rejected__complex.c20v1.o | collect_ips_prog | complex: 68: (15) if r4 == 0xd goto pc+9 BPF program is too  | still rejected |  |  | 1000001 | 1000001 |
| old22 | old14 | rejected__complex.c20v2.o | collect_ips_prog | complex: 65: (2d) if r5 > r1 goto pc+11 BPF program is too l | still rejected |  |  | 1000001 | 1000001 |
| old23 | old02 | rejected__complex.c20v3.o | collect_ips_prog | complex: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old24 | old03 | rejected__complex.c20v4.o | collect_ips_prog | complex: 64: (2d) if r5 > r1 goto pc+11 BPF program is too l | still rejected |  |  | 1000001 | 1000001 |
| old25 | old13 | rejected__complex.c21v1.o | collect_ips_prog | complex: 68: (15) if r4 == 0xd goto pc+9 BPF program is too  | still rejected |  |  | 1000001 | 1000001 |
| old26 | old14 | rejected__complex.c21v2.o | collect_ips_prog | complex: 65: (2d) if r5 > r1 goto pc+11 BPF program is too l | still rejected |  |  | 1000001 | 1000001 |
| old27 | old02 | rejected__complex.c21v3.o | collect_ips_prog | complex: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old28 | old03 | rejected__complex.c21v4.o | collect_ips_prog | complex: 64: (2d) if r5 > r1 goto pc+11 BPF program is too l | still rejected |  |  | 1000001 | 1000001 |
| old29 | old02 | rejected__complex.v3.o | collect_ips_prog | complex: BPF program is too large. Processed 1000001 insn | still rejected |  |  | 1000001 | 1000001 |
| old30 | old03 | rejected__complex.v4.o | collect_ips_prog | complex: 64: (2d) if r5 > r1 goto pc+11 BPF program is too l | still rejected |  |  | 1000001 | 1000001 |
| old31 | old31 | rejected__complex3.c19v1.o | collect_ips_prog | complex3: infinite loop detected at insn 60 | still rejected |  |  | 59 | 58 |
| old32 | old32 | rejected__complex3.c19v2.o | collect_ips_prog | complex3: infinite loop detected at insn 59 | still rejected |  |  | 58 | 58 |
| old33 | old33 | rejected__complex3.c19v3.o | collect_ips_prog | complex3: infinite loop detected at insn 54 | still rejected |  |  | 55 | 53 |
| old34 | old34 | rejected__complex3.c19v4.o | collect_ips_prog | complex3: infinite loop detected at insn 54 | still rejected |  |  | 55 | 53 |
| old35 | old31 | rejected__complex3.c20v1.o | collect_ips_prog | complex3: infinite loop detected at insn 60 | still rejected |  |  | 59 | 58 |
| old36 | old32 | rejected__complex3.c20v2.o | collect_ips_prog | complex3: infinite loop detected at insn 59 | still rejected |  |  | 58 | 58 |
| old37 | old33 | rejected__complex3.c20v3.o | collect_ips_prog | complex3: infinite loop detected at insn 54 | still rejected |  |  | 55 | 53 |
| old38 | old34 | rejected__complex3.c20v4.o | collect_ips_prog | complex3: infinite loop detected at insn 54 | still rejected |  |  | 55 | 53 |
| old39 | old39 | rejected__complex3.c21v1.o | collect_ips_prog | complex3: infinite loop detected at insn 58 | still rejected |  |  | 49 | 48 |
| old40 | old40 | rejected__complex3.c21v2.o | collect_ips_prog | complex3: infinite loop detected at insn 57 | still rejected |  |  | 48 | 48 |
| old41 | old04 | rejected__complex3.c21v3.o | collect_ips_prog | complex3: infinite loop detected at insn 52 | still rejected |  |  | 46 | 45 |
| old42 | old05 | rejected__complex3.c21v4.o | collect_ips_prog | complex3: infinite loop detected at insn 52 | still rejected |  |  | 46 | 45 |
| old43 | old04 | rejected__complex3.v3.o | collect_ips_prog | complex3: infinite loop detected at insn 52 | still rejected |  |  | 46 | 45 |
| old44 | old05 | rejected__complex3.v4.o | collect_ips_prog | complex3: infinite loop detected at insn 52 | still rejected |  |  | 46 | 45 |
