# The 8 tracexec programs that load without ePass and exceed the limit with ePass's default-pipeline output (6.12.120)

Objects `71dc053` (PR #106) built with clang 20 and 21 (release): the four big programs of each load without ePass at 924,018 to 928,138 verifier instructions and are rejected (E2BIG) when ePass's output is loaded. Loaded three ways with the hook loader (`guest/autoreload.sh`): ePass off, `LIBBPF_ENABLE_EPASS=1`, and `LIBBPF_ENABLE_EPASS=1 LIBBPF_ENABLE_AUTORELOAD=1`, with which libbpf loads the original instructions again after a rejection.

| object | program | ePass off | ePass on | ePass on + autoreload | loader messages (autoreload) |
|---|---|---|---|---|---|
| 71dc053_c20_rel | sys_execve | loads, 924,018 processed, 1362 insns | rejected (1,000,001 processed), 1341 insns | loads, 924,018 processed, 1362 insns | Reloading using original instructions |
| 71dc053_c20_rel | sys_execveat | loads, 924,050 processed, 1389 insns | rejected (1,000,001 processed), 1367 insns | loads, 924,050 processed, 1389 insns | Reloading using original instructions |
| 71dc053_c20_rel | compat_sys_execve | loads, 924,024 processed, 1368 insns | rejected (1,000,001 processed), 1348 insns | loads, 924,024 processed, 1368 insns | Reloading using original instructions |
| 71dc053_c20_rel | compat_sys_execveat | loads, 924,058 processed, 1397 insns | rejected (1,000,001 processed), 1375 insns | loads, 924,058 processed, 1397 insns | Reloading using original instructions |
| 71dc053_c21_rel | sys_execve | loads, 928,098 processed, 1360 insns | rejected (1,000,001 processed), 1338 insns | loads, 928,098 processed, 1360 insns | Reloading using original instructions |
| 71dc053_c21_rel | sys_execveat | loads, 928,130 processed, 1387 insns | rejected (1,000,001 processed), 1364 insns | loads, 928,130 processed, 1387 insns | Reloading using original instructions |
| 71dc053_c21_rel | compat_sys_execve | loads, 928,104 processed, 1366 insns | rejected (1,000,001 processed), 1345 insns | loads, 928,104 processed, 1366 insns | Reloading using original instructions |
| 71dc053_c21_rel | compat_sys_execveat | loads, 928,138 processed, 1395 insns | rejected (1,000,001 processed), 1372 insns | loads, 928,138 processed, 1395 insns | Reloading using original instructions |

With ePass on and no retry 0 of 8 load; with the retry 8 of 8 load, each with the original bytecode and the original verifier work (the same counts as with ePass off). ePass's own messages: `prog '<name>': BPF program load failed: -E2BIG` without the retry; with it the loader prints `Reloading using original instructions` (a plain `printf`, not a libbpf log line) and the program loads.
