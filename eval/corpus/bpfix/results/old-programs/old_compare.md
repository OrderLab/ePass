| set | program | 6.6 | 6.12 | 7.2.8 | error 6.6 | error 6.12 |
|---|---|---|---|---|---|---|
| bpftests | lsm::prog | ACCEPTED | ACCEPTED | ENV |  |  |
| bpftests | mask::prog | FALSE-REJ | FALSE-REJ | ACCEPTED | math between map_value pointer and register with unbounded min value is not allowed | math between map_value pointer and register with unbounded min value is not allowed |
| custom | b2b::prog | FALSE-REJ | FALSE-REJ | ACCEPTED | Global function call1() doesn't return scalar. Only those are supported. | Caller passes invalid args into func#1 ('call1') |
| custom | test_asm::prog | FALSE-REJ | FALSE-REJ | ACCEPTED | Global function pk() doesn't return scalar. Only those are supported. | Caller passes invalid args into func#2 ('pk') |
| evaluation | masking_map_val_accepted::handle_tracepoint | FALSE-REJ | ACCEPTED | ACCEPTED | R2 max value is outside of the allowed memory range |  |
| evaluation | masking_map_val_rejected::handle_tracepoint | FALSE-REJ | FALSE-REJ | ACCEPTED | R2 max value is outside of the allowed memory range | R2 max value is outside of the allowed memory range |
| evaluation | masking_mask::prog | FALSE-REJ | FALSE-REJ | ACCEPTED | math between map_value pointer and register with unbounded min value is not allowed | math between map_value pointer and register with unbounded min value is not allowed |
| progs | mask::prog | FALSE-REJ | FALSE-REJ | ACCEPTED | math between map_value pointer and register with unbounded min value is not allowed | math between map_value pointer and register with unbounded min value is not allowed |
| progs_libbpf | lsm.bpf::prog | ACCEPTED | ACCEPTED | ENV |  |  |
| progs_tengjiang | access_control::prog | ACCEPTED | ACCEPTED | ENV |  |  |
| progs_tengjiang | access_control::lsm_access_control_file_permission | ACCEPTED | ACCEPTED | ENV |  |  |
| rejected | map_val_accepted::handle_tracepoint | FALSE-REJ | ACCEPTED | ACCEPTED | R2 max value is outside of the allowed memory range |  |
| rejected | map_val_rejected::handle_tracepoint | FALSE-REJ | FALSE-REJ | ACCEPTED | R2 max value is outside of the allowed memory range | R2 max value is outside of the allowed memory range |
| prebuilt | hbm_edt_kern::_hbm_out_cg | ACCEPTED | ACCEPTED | LOADER |  |  |
| prebuilt | hbm_out_kern::_hbm_out_cg | ACCEPTED | ACCEPTED | LOADER |  |  |
| prebuilt | sock_flags.bpf::bpf_prog1 | ACCEPTED | ACCEPTED | LOADER |  |  |
| prebuilt | sock_flags.bpf::bpf_prog2 | ACCEPTED | ACCEPTED | LOADER |  |  |
| prebuilt | tracex7.bpf::bpf_prog1 | ACCEPTED | ACCEPTED | ENV |  |  |
