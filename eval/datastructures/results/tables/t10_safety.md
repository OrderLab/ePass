Injected-error outcomes per backend (retval -14 = the backend trapped the access).  Cell: outcome on 6.12.120 and on 7.2.8 (shown once when identical).  `silent` = no check fired, the access/alloc went through (details in the per-test sums); identical in every round of each kernel.

| test | A | Ap | B | Bn | C | Cc | D | De | Ad | Ade |
|---|---|---|---|---|---|---|---|---|---|---|
| uaf_read | silent | silent | silent | silent | silent | silent | TRAP | TRAP | TRAP | TRAP |
| oob_read_in_heap | silent | silent | silent | silent | silent | silent | TRAP | TRAP | TRAP | TRAP |
| double_free | silent | silent | silent | silent | silent | silent | TRAP | TRAP | TRAP | TRAP |
| wild_ptr_read | silent | silent | silent | silent | TRAP | TRAP | TRAP | TRAP | TRAP | TRAP |
| null_read | silent | silent | silent | silent | silent | silent | TRAP | TRAP | TRAP | TRAP |
| uaf_write_corrupts_freelist | silent | silent | silent | silent | silent | silent | TRAP | TRAP | TRAP | TRAP |
| oob_read_far | silent | silent | silent | silent | TRAP | TRAP | TRAP | TRAP | silent | silent |

traps per backend (of 7): A 0 | 0, Ap 0 | 0, B 0 | 0, Bn 0 | 0, C 2 | 2, Cc 2 | 2, D 7 | 7, De 7 | 7, Ad 6 | 6, Ade 6 | 6
