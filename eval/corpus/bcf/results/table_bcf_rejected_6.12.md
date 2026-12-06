| original error class (6.12 stock) | programs | ePass compiled | ePass fell back | no ePass outcome (libbpf failed first) | **load after the default pipeline** | only because an undefined register is defined as 0 | other cause |
|---|---|---|---|---|---|---|---|
| ldx: R? invalid mem access 'scalar' | 2061 | 2031 | 30 | 0 | **0** | 0 | 0 |
| load error before verification (cilium tail-call programs: prog type unspec) | 742 | 0 | 0 | 742 | **0** | 0 | 0 |
| stx: R? !read_ok | 299 | 299 | 0 | 0 | **244** | 244 | 0 |
| call: R? type=scalar expected=fp, pkt, pkt_meta, map_key, map_value, mem, ri | 272 | 272 | 0 | 0 | **0** | 0 | 0 |
| stx: invalid size of register spill | 51 | 51 | 0 | 0 | **12** | 0 | 12 |
| alu64: R? !read_ok | 22 | 22 | 0 | 0 | **22** | 22 | 0 |
| call: invalid access to map value, value_size=N off=N size=N | 11 | 11 | 0 | 0 | **0** | 0 | 0 |
| stx: invalid access to map value, value_size=N off=N size=N | 11 | 11 | 0 | 0 | **0** | 0 | 0 |
| ldx: invalid access to map value, value_size=N off=N size=N | 8 | 8 | 0 | 0 | **0** | 0 | 0 |
| ldx: invalid access to packet, off=N size=N, R? | 6 | 6 | 0 | 0 | **0** | 0 | 0 |
| alu32: R? !read_ok | 6 | 6 | 0 | 0 | **6** | 6 | 0 |
| ldx: dereference of modified ctx ptr R? off=N disallowed | 2 | 2 | 0 | 0 | **0** | 0 | 0 |
| ldx: invalid variable-offset read from stack R? var_off=(X; X) off=N size=N | 2 | 2 | 0 | 0 | **0** | 0 | 0 |
| alu64: math between map_value pointer and register with unbounded min value i | 1 | 1 | 0 | 0 | **0** | 0 | 0 |
| alu64: math between fp pointer and register with unbounded min value is not a | 1 | 1 | 0 | 0 | **0** | 0 | 0 |
| alu64: R? bitwise operator |= on pointer prohibited | 1 | 1 | 0 | 0 | **0** | 0 | 0 |
| **total** | 3496 | 2724 | 30 | 742 | **284** | 272 | 12 |
