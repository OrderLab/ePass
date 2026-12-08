# Records and the ePass hook of libbpf (objects with the section, channel kernel)

| program | mode | verdict, count | records sent | hints line (records/applied) | libbpf |
|---|---|---|---|---|---|
| tracexec 71dc053 clang 17 release, sys_execve (ePass compiles it) | no hook | OK 4700 | 2 | 2/16 | loaded with 2 verifier hints |
| tracexec 71dc053 clang 17 release, sys_execve (ePass compiles it) | user-space hook | FAIL 1000001 | 0 | - | ePass rewrote the program, its 2 verifier hints are not sent |
| tracexec 71dc053 clang 17 release, sys_execve (ePass compiles it) | user-space hook + autoreload | OK 4700 | 2 | 2/16 | ePass rewrote the program, its 2 verifier hints are not sent; loaded with 2 verifier hints |
| tracexec 71dc053 clang 17 release, sys_execve (ePass compiles it) | in-kernel ePass requested | FAIL 1000001 | 0 | - | load with 2 verifier hints failed: -E2BIG; loading again without them |
| tracexec 71dc053 clang 17 release, sys_execve (ePass compiles it) | LIBBPF_EPASS_HINTS=0 | FAIL 1000001 | 0 | - |  |
| tracexec de25344 clang 21 debug, sys_execve (ePass cannot compile it) | no hook | OK 3978 | 2 | 2/16 | loaded with 2 verifier hints |
| tracexec de25344 clang 21 debug, sys_execve (ePass cannot compile it) | user-space hook | OK 3978 | 2 | 2/16 | ePass failed (-ENOSPC), loading the original program; loaded with 2 verifier hints |
| tracexec de25344 clang 21 debug, sys_execve (ePass cannot compile it) | user-space hook + autoreload | OK 3978 | 2 | 2/16 | ePass failed (-ENOSPC), loading the original program; loaded with 2 verifier hints |
| tracexec de25344 clang 21 debug, sys_execve (ePass cannot compile it) | in-kernel ePass requested | OK 3978 | 2 | 2/16 | loaded with 2 verifier hints |
| tracexec de25344 clang 21 debug, sys_execve (ePass cannot compile it) | LIBBPF_EPASS_HINTS=0 | FAIL 1000001 | 0 | - |  |
| BCF bcf014 calico_tc_skb_new_flow_entrypoint | no hook | OK 9498 | 6 | 6/33 | loaded with 6 verifier hints |
| BCF bcf014 calico_tc_skb_new_flow_entrypoint | user-space hook | OK 72297 | 0 | - | ePass rewrote the program, its 6 verifier hints are not sent |
| BCF bcf014 calico_tc_skb_new_flow_entrypoint | user-space hook + autoreload | OK 72297 | 0 | - | ePass rewrote the program, its 6 verifier hints are not sent |
| BCF bcf014 calico_tc_skb_new_flow_entrypoint | in-kernel ePass requested | OK 72297 | 6 | - | loaded with 6 verifier hints |
| BCF bcf014 calico_tc_skb_new_flow_entrypoint | LIBBPF_EPASS_HINTS=0 | OK 59869 | 0 | - |  |
