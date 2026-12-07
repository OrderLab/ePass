## A. Programs rejected for complexity on 6.18.66 and accepted on 6.12.120: tracexec (64 programs = 16 objects x 4: sys_execve, sys_execveat, compat_sys_execve, compat_sys_execveat)

| object | orig on 6.18 | orig on 6.12 | ePass default pipeline on 6.18 (ok/4) | ePass baseline on 6.18 | tuned on 6.18 (4 programs) | sites kept | loads (sum) | search s (sum) | insns added | result |
|---|---|---|---|---|---|---|---|---|---|---|
| 71dc053_c18_debug | >1,000,000 (4/4 rejected) | 793,850..793,885 | 0/4 | not compiled | - | - | 0 | 6 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| 71dc053_c18_rel | >1,000,000 (4/4 rejected) | 779,692..779,732 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **2,984..3,019** accepted 4/4 | 3/3/3/3 | 316 | 148 | 25/25/25/25 | repaired |
| 71dc053_c19_debug | >1,000,000 (4/4 rejected) | 915,213..915,248 | 0/4 | not compiled | - | - | 0 | 5 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| 71dc053_c19_rel | >1,000,000 (4/4 rejected) | 774,890..774,930 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **2,984..3,019** accepted 4/4 | 3/3/3/3 | 316 | 155 | 25/25/25/25 | repaired |
| 71dc053_c20_debug | >1,000,000 (4/4 rejected) | 955,076..955,111 | 0/4 | not compiled | - | - | 0 | 5 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| 71dc053_c20_rel | >1,000,000 (4/4 rejected) | 924,018..924,058 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **3,425..3,460** accepted 4/4 | 3/3/3/3 | 364 | 206 | 24/24/24/24 | repaired |
| 71dc053_c21_debug | >1,000,000 (4/4 rejected) | 959,142..959,177 | 0/4 | not compiled | - | - | 0 | 6 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| 71dc053_c21_rel | >1,000,000 (4/4 rejected) | 928,098..928,138 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **5,164..5,199** accepted 4/4 | 2/2/2/2 | 348 | 172 | 13/13/13/13 | repaired |
| de25344_c18_debug | >1,000,000 (4/4 rejected) | 821,721..821,756 | 0/4 | not compiled | - | - | 0 | 4 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| de25344_c18_rel | >1,000,000 (4/4 rejected) | 782,570..782,605 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **5,110..5,145** accepted 4/4 | 3/3/3/3 | 296 | 166 | 12/12/12/12 | repaired |
| de25344_c19_debug | >1,000,000 (4/4 rejected) | 949,965..950,000 | 0/4 | not compiled | - | - | 0 | 4 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| de25344_c19_rel | >1,000,000 (4/4 rejected) | 777,886..777,921 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **5,108..5,143** accepted 4/4 | 3/3/3/3 | 296 | 162 | 12/12/12/12 | repaired |
| e50de2f_c18_debug | >1,000,000 (4/4 rejected) | 821,757..821,792 | 0/4 | not compiled | - | - | 0 | 3 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| e50de2f_c18_rel | >1,000,000 (4/4 rejected) | 782,573..782,613 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **5,113..5,148** accepted 4/4 | 3/3/3/3 | 296 | 140 | 12/12/12/12 | repaired |
| e50de2f_c19_debug | >1,000,000 (4/4 rejected) | 950,001..950,036 | 0/4 | not compiled | - | - | 0 | 4 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| e50de2f_c19_rel | >1,000,000 (4/4 rejected) | 777,889..777,929 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **5,111..5,146** accepted 4/4 | 3/3/3/3 | 296 | 150 | 12/12/12/12 | repaired |

**32 of 64 programs repaired**, **32 not repairable** by this pipeline.

