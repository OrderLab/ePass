
## Run-time cost, repeated (6.12.120, e50de2f clang 18 release, original vs repaired, 7 alternating runs each, median ns per program run over the whole workload; `results/behaviour/runtime_g612d/`)

| program | original median | min-max | repaired median | min-max | repaired/original |
|---|---|---|---|---|---|
| sys_execve | 13134 | 11878-24116 | 14688 | 11754-16451 | 1.12 |
| compat_sys_execve | 11321 | 4428-12012 | 11341 | 10500-15209 | 1.00 |
| sys_execveat | 157761802 | 145948362-159293166 | 158403076 | 143536451-162208554 | 1.00 |
| compat_sys_execveat | 10970 | 4714-12078 | 11406 | 8030-15253 | 1.04 |
| sys_exit_execve | 7331 | 3462-8150 | 8019 | 6727-11245 | 1.09 |
| trace_fork | 8437 | 6467-17447 | 8554 | 6411-10206 | 1.01 |
| handle_exit | 7495 | 6606-8594 | 8493 | 6707-9267 | 1.13 |

`sys_execveat` is dominated by tracexec itself: for a *native* execveat it reads envp from the wrong register at these commits and walks tens of thousands of garbage pointers (150 ms per call, in the original as well). The two forget sites sit in the fd-bitmap callbacks, which run once per fd-bitmap word / set bit per exec; on this workload the repaired `sys_execve` costs about 12% more than the original (median), the others 0-13% (within the spread). One kernel, one object, VM on a shared host.
