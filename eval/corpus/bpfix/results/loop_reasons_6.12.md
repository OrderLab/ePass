| rank | reason (primary) | cases |
|---|---|---|
| 1 | bpf-to-bpf calls / callbacks (object has subprograms) | 31 |
| 2 | kfunc / dynptr / iterator / irq / reference-lifecycle rules | 31 |
| 3 | pointer misuse (scalar/ctx/fp pointer deref or arithmetic the verifier prohibits) | 29 |
| 4 | packet access / packet-pointer arithmetic | 29 |
| 5 | stack access (outside frame / misaligned / variable offset / frame limit) | 16 |
| 6 | helper argument type error (R# type=... expected=...) | 15 |
| 7 | uninitialised register read (R# !read_ok) | 12 |
| 8 | access outside the object even at zero offset (real OOB) | 10 |
| 9 | other: unhandled verifier message: Some("invalid func unknown#20020 | 10 |
| 10 | program type / helper availability (environment) | 5 |
| 11 | context / sock-field access | 4 |
| 12 | range guard inserted but verifier still rejects (non-relational / path-sensitive) | 4 |
| 13 | planner could not obtain register state / size bound | 3 |
| 14 | other: unhandled verifier message: Some("dereference of modified ct | 1 |
| 15 | other: unhandled verifier message: Some("arg 1 is an unacquired ref | 1 |
| 16 | complexity limit (1M insns) and loop_counter needs 8 free stack bytes | 1 |
| 17 | other: unhandled verifier message: Some("At program exit the regist | 1 |
