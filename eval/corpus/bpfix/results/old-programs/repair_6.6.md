| object (build) | stock 6.6 | pipeline alone | repair loop |
|---|---|---|---|
| bpftests__complex.v3 prog | FAIL | FAIL | not loaded |
| bpftests__complex.v4 prog | FAIL | FAIL | not loaded |
| bpftests__mask.v3 prog | FAIL | FAIL | guard clamp(size:25:1:39:0;ptr:26:0:36) |
| bpftests__mask.v4 prog | FAIL | FAIL | guard clamp(size:15:1:39:0;ptr:16:0:36) |
| custom__b2b.v3 prog | FAIL | FAIL | not loaded |
| custom__b2b.v4 prog | FAIL | FAIL | not loaded |
| custom__complex.v3 collect_ips_prog | FAIL | FAIL | not loaded |
| custom__complex.v4 collect_ips_prog | FAIL | FAIL | not loaded |
| custom__complex3.v3 collect_ips_prog | FAIL | FAIL | not loaded |
| custom__complex3.v4 collect_ips_prog | FAIL | FAIL | not loaded |
| custom__loop1.v3 prog | FAIL | FAIL | narrowing loop_counter(20833) |
| custom__loop1.v4 prog | FAIL | FAIL | narrowing loop_counter(20833) |
| custom__test_asm.v3 prog | FAIL | FAIL | not loaded |
| custom__test_asm.v4 prog | FAIL | FAIL | not loaded |
| evaluation__counter_complex.v3 prog | FAIL | FAIL | not loaded |
| evaluation__counter_complex.v4 prog | FAIL | FAIL | not loaded |
| evaluation__masking_map_val_accepted.v3 handle_tracepoint | FAIL | FAIL | guard remat(61:0),clamp(ptr:61:0:103) |
| evaluation__masking_map_val_accepted.v4 handle_tracepoint | FAIL | FAIL | guard remat(56:0),clamp(ptr:56:0:103) |
| evaluation__masking_map_val_rejected.v3 handle_tracepoint | FAIL | FAIL | guard remat(60:0),clamp(ptr:60:0:103) |
| evaluation__masking_map_val_rejected.v4 handle_tracepoint | FAIL | FAIL | guard remat(55:0),clamp(ptr:55:0:103) |
| evaluation__masking_mask.v3 prog | FAIL | FAIL | guard clamp(size:25:1:39:0;ptr:26:0:36) |
| evaluation__masking_mask.v4 prog | FAIL | FAIL | guard clamp(size:15:1:39:0;ptr:16:0:36) |
| harness__masking2_full.v3 handle_exit_read | FAIL | FAIL | narrowing remat(39:0;39:1),clamp(narrow:39:0:1:4108) |
| harness__masking2_full.v4 handle_exit_read | FAIL | FAIL | narrowing remat(38:0;38:1),clamp(narrow:38:0:1:4108) |
| harness__maskings1_full.v3 prog | FAIL | FAIL | guard clamp(ptr:39:0:1023) |
| harness__maskings1_full.v4 prog | FAIL | FAIL | guard clamp(ptr:38:0:1023) |
| progs__mask.v3 prog | FAIL | FAIL | guard clamp(size:13:1:399:0;ptr:14:0:396) |
| progs__mask.v4 prog | FAIL | FAIL | guard clamp(size:13:1:399:0;ptr:14:0:396) |
| rejected__complex.v3 collect_ips_prog | FAIL | FAIL | not loaded |
| rejected__complex.v4 collect_ips_prog | FAIL | FAIL | not loaded |
| rejected__complex3.v3 collect_ips_prog | FAIL | FAIL | not loaded |
| rejected__complex3.v4 collect_ips_prog | FAIL | FAIL | not loaded |
| rejected__map_val_accepted.v3 handle_tracepoint | FAIL | FAIL | guard remat(61:0),clamp(ptr:61:0:103) |
| rejected__map_val_accepted.v4 handle_tracepoint | FAIL | FAIL | guard remat(56:0),clamp(ptr:56:0:103) |
| rejected__map_val_rejected.v3 handle_tracepoint | FAIL | FAIL | guard remat(60:0),clamp(ptr:60:0:103) |
| rejected__map_val_rejected.v4 handle_tracepoint | FAIL | FAIL | guard remat(55:0),clamp(ptr:55:0:103) |

counts: guard: 16, narrowing: 4, not: 16
