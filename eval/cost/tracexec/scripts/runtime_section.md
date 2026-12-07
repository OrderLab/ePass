## Run-time cost, repeated (6.12.120, e50de2f clang 18 release, original vs repaired, 7 alternating runs each, median ns per program run over the whole workload)

| program | original median | min-max | repaired median | min-max | repaired/original |
|---|---|---|---|---|---|
| sys_execve | 14244 | 7943-21440 | 14839 | 13540-19407 | 1.04 |
| compat_sys_execve | 10690 | 10449-70652 | 10720 | 10560-14417 | 1.00 |
| sys_execveat | 653540158 | 620236184-672395501 | 642068704 | 623392046-662646660 | 0.98 |
| compat_sys_execveat | 10484 | 10354-10625 | 10500 | 10404-12839 | 1.00 |
| sys_exit_execve | 7689 | 5057-9767 | 8015 | 7257-8631 | 1.04 |
| trace_fork | 7077 | 3987-7850 | 7635 | 7134-8054 | 1.08 |
| handle_exit | 7538 | 6156-8268 | 7805 | 7396-8468 | 1.04 |

`sys_execveat` is dominated by tracexec itself: for a *native* execveat it reads envp from the wrong register at these commits and walks tens of thousands of garbage pointers (about 650 ms per call, in the original as well). The two forget sites sit in the fd-bitmap callbacks, which run once per fd-bitmap word / set bit per exec; on this workload the repaired `sys_execve` costs 4 % more than the original (median of 7 runs on an otherwise idle guest), the other programs 0 to 8 % (within the spread).
The same measurement with 21 alternating runs gives 1.09 for `sys_execve` (13,271 against 14,500 ns, spread 12,319 to 16,400 and 8,097 to 21,244), 1.00 for `compat_sys_execve`, `sys_execveat` and `compat_sys_execveat`, 1.02 to 1.06 for the others. A first set of 7 runs made while two searches ran on the same guest gave 0.93 for `sys_execve`: the ratio is known to within about +-10 % only (one kernel, one object, a VM on a shared host; the merged tree's measurement gave 1.12).

