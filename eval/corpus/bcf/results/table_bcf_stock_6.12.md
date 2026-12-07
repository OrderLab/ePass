# BCF dataset: stock verifier verdicts, Linux 6.12.120 vs Linux 7.2.8 (the newer kernel)

Loader: the static `veristat-stock` (libbpf 1.8, unmodified veristat), root, one process per chunk of 25 objects, `nice`. 1588 objects, 10,358 programs, same objects and same loader on both kernels.
6.12 raw: `$EVAL_RAW/bcf/bcf.stock.all.csv` (verdicts), `bcf.stock.faillog` (verifier log tails of the failures), `bcf_programs_6.12.csv` (per program). Newer kernel: `bcf_programs_7.2.csv`.

## Verdicts

| | 7.2.8 | 6.12.120 |
|---|---:|---:|
| accepted | 6,791 | 6,862 |
| rejected | 2,761 | 2,754 |
| not loadable | 806 | 742 |
| total | 10,358 | 10,358 |

## Error classes (verifier rejections and load errors)

| class (first line of the verifier message, kind of the failing instruction) | 7.2.8 | 6.12 |
|---|---:|---:|
| ldx: R? invalid mem access 'scalar' | 2061 | 2061 |
| not loadable before verification (libbpf: prog type unspec / cgroup type; see text) | 806 | 742 |
| stx: R? !read_ok | 299 | 299 |
| call: R? type=scalar expected=fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_me | 272 | 272 |
| stx: invalid size of register spill | 51 | 51 |
| alu64: R? !read_ok | 0 | 22 |
| ldx: BPF program is too large (1M limit) | 12 | 0 |
| call: invalid access to map value, value_size=N off=N size=N | 11 | 11 |
| stx: invalid access to map value, value_size=N off=N size=N | 11 | 11 |
| ldx: invalid access to map value, value_size=N off=N size=N | 8 | 8 |
| ldx: invalid access to packet, off=N size=N, R? | 6 | 6 |
| alu64: BPF program is too large (1M limit) | 6 | 0 |
| alu32: R? !read_ok | 6 | 6 |
| jmp32: BPF program is too large (1M limit) | 6 | 0 |
| stx: BPF program is too large (1M limit) | 4 | 0 |
| ldx: dereference of modified ctx ptr R? off=N disallowed | 0 | 2 |
| alu64: R? pointer arithmetic on buf_or_null prohibited, null-check it first | 2 | 0 |
| jmp32:  | 2 | 0 |
| ldx: invalid variable-offset read from stack R? var_off=(X; X) off=N size=N | 2 | 2 |
| alu64: R? bitwise operator |= on pointer prohibited | 1 | 1 |
| alu64: math between fp pointer and register with unbounded min value is not allowed | 0 | 1 |
| alu64: math between map_value pointer and register with unbounded min value is not a | 1 | 1 |

## Transitions 7.2.8 -> 6.12 (programs)

| 7.2.8 | 6.12 | programs |
|---|---|---:|
| accepted | accepted | 6790 |
| accepted | rejected | 1 |
| not loadable | accepted | 42 |
| not loadable | not loadable | 742 |
| not loadable | rejected | 22 |
| rejected | accepted | 30 |
| rejected | rejected | 2731 |

### Accepted on 7.2.8, not accepted on 6.12 (by 6.12 error class)

| 6.12 class | programs | program |
|---|---:|---|
| alu64: math between fp pointer and register with unbounded min value is not allowed | 1 | collected__tcp_conn_tuner.bpf.o:conn_tuner_sockops |

### Not accepted on 7.2.8, accepted on 6.12 (by 7.2.8 error class)

| 7.2.8 class | programs |
|---|---:|
| not loadable before verification (libbpf: prog type unspec / cgroup type; see text) | 42 |
| ldx: BPF program is too large (1M limit) | 12 |
| alu64: BPF program is too large (1M limit) | 6 |
| jmp32: BPF program is too large (1M limit) | 6 |
| stx: BPF program is too large (1M limit) | 4 |
| jmp32:  | 2 |

### Not accepted on both: class unchanged for

3471 of 3495 programs (same error class and failing instruction kind). Changed: 22 x [not loadable before verification (libbpf: prog type unspec / cgroup type; see text)] -> [alu64: R? !read_ok]; 2 x [alu64: R? pointer arithmetic on buf_or_null prohibited, null-check it first] -> [ldx: dereference of modified ctx ptr R? off=N disallowed]
