# Kernel-level check (BPF_PROG_TEST_RUN) of xadd_dead / sdiv_lower

Program: `corpus/trun/port_run.bpf.c` built with clang-21 -mcpu=v4; `sd` = 10 signed div/mod forms on (a,b) from the packet, `xa` = dead-result atomic fetch-adds on .bss counters.
Reference outputs: Debian 13 (6.12.118) loading the v4 object as is (native sdiv/smod, atomic fetch). "stock" = same object, ePass off; "ePass v3/v1" = ePass with both lowerings, targeting isa=v3 / isa=v1.

| program | kernel | mode | loaded | insns | cases | outputs equal to 6.12 native | error when not loaded |
|---|---|---|---|---:|---:|---:|---|
| sd | 5.4 | stock | no |  | 0 (ref 1029) | 0 | BPF_ALU uses reserved fields |
| sd | 5.4 | epass_v3 | yes | 126 | 1029 (ref 1029) | 1029 |  |
| sd | 5.4 | epass_v1 | yes | 126 | 1029 (ref 1029) | 1029 |  |
| sd | 5.10 | stock | no |  | 0 (ref 1029) | 0 | BPF_ALU uses reserved fields |
| sd | 5.10 | epass_v3 | yes | 126 | 1029 (ref 1029) | 1029 |  |
| sd | 5.10 | epass_v1 | yes | 126 | 1029 (ref 1029) | 1029 |  |
| sd | 5.15 | stock | no |  | 0 (ref 1029) | 0 | BPF_ALU uses reserved fields |
| sd | 5.15 | epass_v3 | yes | 126 | 1029 (ref 1029) | 1029 |  |
| sd | 5.15 | epass_v1 | yes | 126 | 1029 (ref 1029) | 1029 |  |
| sd | 6.1 | stock | no |  | 0 (ref 1029) | 0 | BPF_ALU uses reserved fields |
| sd | 6.1 | epass_v3 | yes | 126 | 1029 (ref 1029) | 1029 |  |
| sd | 6.1 | epass_v1 | yes | 126 | 1029 (ref 1029) | 1029 |  |
| sd | 6.8 | stock | yes | 70 | 1029 (ref 1029) | 1029 |  |
| sd | 6.8 | epass_v3 | yes | 126 | 1029 (ref 1029) | 1029 |  |
| sd | 6.8 | epass_v1 | yes | 126 | 1029 (ref 1029) | 1029 |  |
| sd | 6.12 | stock | yes | 70 | 1029 (ref 1029) | 1029 |  |
| sd | 6.12 | epass_v3 | yes | 126 | 1029 (ref 1029) | 1029 |  |
| sd | 6.12 | epass_v1 | yes | 126 | 1029 (ref 1029) | 1029 |  |
| xa | 5.4 | stock | no |  | 0 (ref 30) | 0 | BPF_STX uses reserved fields |
| xa | 5.4 | epass_v3 | yes | 22 | 30 (ref 30) | 30 |  |
| xa | 5.4 | epass_v1 | yes | 22 | 30 (ref 30) | 30 |  |
| xa | 5.10 | stock | no |  | 0 (ref 30) | 0 | BPF_STX uses reserved fields |
| xa | 5.10 | epass_v3 | yes | 22 | 30 (ref 30) | 30 |  |
| xa | 5.10 | epass_v1 | yes | 22 | 30 (ref 30) | 30 |  |
| xa | 5.15 | stock | yes | 21 | 30 (ref 30) | 30 |  |
| xa | 5.15 | epass_v3 | yes | 22 | 30 (ref 30) | 30 |  |
| xa | 5.15 | epass_v1 | yes | 22 | 30 (ref 30) | 30 |  |
| xa | 6.1 | stock | yes | 21 | 30 (ref 30) | 30 |  |
| xa | 6.1 | epass_v3 | yes | 22 | 30 (ref 30) | 30 |  |
| xa | 6.1 | epass_v1 | yes | 22 | 30 (ref 30) | 30 |  |
| xa | 6.8 | stock | yes | 21 | 30 (ref 30) | 30 |  |
| xa | 6.8 | epass_v3 | yes | 22 | 30 (ref 30) | 30 |  |
| xa | 6.8 | epass_v1 | yes | 22 | 30 (ref 30) | 30 |  |
| xa | 6.12 | stock | yes | 21 | 30 (ref 30) | 30 |  |
| xa | 6.12 | epass_v3 | yes | 22 | 30 (ref 30) | 30 |  |
| xa | 6.12 | epass_v1 | yes | 22 | 30 (ref 30) | 30 |  |
