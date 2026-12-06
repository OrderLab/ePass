Source_bug cases that load on 6.12 after pipeline + loop: 19 (7.2.8: 21). Same kind of fix as the human one: 16, different: 3.
Repaired on 7.2.8 but not on 6.12: github-commit-bcc-d4e505c1e4ed, stackoverflow-76637174

| human fix_type | same kind | different |
|---|---|---|
| bounds_check | 9 | 1 |
| helper_api | 0 | 1 |
| null_check | 7 | 0 |
| type_cast | 0 | 1 |

| case | human fix_type | directive 6.12 (7.2.8 if different) | outcome | insns added | same kind | note (judgement) |
|---|---|---|---|---|---|---|
| github-aya-rs-aya-1062 | bounds_check | `clamp(size:6:1:64:0)` | guard | 3 | same | human: mask/convert length to unsigned; ePass: unsigned compare on the helper length (<=64), aborts instead of masking |
| github-aya-rs-aya-1207 | bounds_check | `clamp(size:5:3:32:1)` | narrowed | 5 | same | human: clamp size to >=1; ePass: guard 1<=size<=32 that ABORTS on size 0 (narrowing: the C program would continue) |
| github-aya-rs-aya-1267 | bounds_check | `clamp(size:5:3:32:1)` | narrowed | 5 | same | as aya-1207 |
| github-aya-rs-aya-863 | bounds_check | `clamp(size:21:4:64:0)` | guard | 1 | same | human: mask/clamp size non-negative; ePass: unsigned guard size<=64 |
| github-cilium-cilium-36936 | null_check | `clamp(nonnull:7:0)` | guard | 2 | same | human: NULL check before the deref; ePass: nonnull guard at the deref, aborts (throw_ret) where the C intent was an else-path |
| github-cilium-cilium-37478 | null_check | `clamp(nonnull:7:0)` | guard | 2 | same | as 36936 |
| github-commit-bcc-0ae562c8862f | helper_api | `clamp(size:25:1:519:0;ptr:26:0:512)` | guard | 4 | different | human: avoid map-value pointer arithmetic / use probe_read after explicit bounds (helper_api); ePass: range guards on index and size |
| github-commit-bcc-0cfd665b49d8 | type_cast | `clamp(size:10:1:32:0)` | guard | 6 | different | human: keep data_loc offset/len unsigned (type fix at the source of the value); ePass: value guard len<=32 at the helper call |
| github-commit-cilium-46024c6c4a30 | null_check | `clamp(nonnull:12:0)` | guard | 4 | same | human: put the nullable pointer into the branch condition; ePass: nonnull guard at the field read (abort, not the else-branch) |
| github-commit-cilium-f51f4dfac542 | null_check | `clamp(nonnull:8:0)` | guard | 2 | same | human: check returned NAT state pointer before use; ePass: nonnull guard at the read |
| github-iovisor-bcc-10 | null_check | `clamp(nonnull:7:0)` | guard | 3 | same | human: dereference only after a visible null check; ePass: nonnull guard at the deref |
| github-iovisor-bcc-3269 | bounds_check | `clamp(size:17:3:1024:1)` | narrowed | 4 | same | human: clamp helper length to a non-zero bounded range; ePass: guard 1<=len<=1024 (aborts on len 0: narrowing) |
| ters-iter-err-too-permissive2-raw-tp-177534f5 | null_check | `clamp(nonnull:33:0)` | guard | 3 | same | intentional negative test; human: repeat the NULL check on the final lookup; ePass: nonnull guard at the store |
| ters-iter-err-too-permissive3-raw-tp-969d109d | null_check | `clamp(nonnull:28:0)` | guard | 1 | same | intentional negative test; human: check map_val itself at the deref; ePass: nonnull guard at the store |
| stackoverflow-72074115 | bounds_check | `clamp(ptr:7:0:63)` | guard | 3 | different | fixed/ moves the 64-entry lookup table definition (data change, hunk 9 lines above); ePass: index guard <=63 at the load |
| stackoverflow-77713434 | bounds_check | `clamp(narrow:25:0:1:70)` | narrowed | 6 | same | human: clamp helper read size to the destination map-value size; ePass: clamp narrow (offset<=35 and size<=35 of 70 bytes), loses valid long reads |
| stackoverflow-78196801 | bounds_check | `clamp(ptr:13:0:19)` | guard | 1 | same | human: clamp/validate the offset against the 24-byte value size; ePass: guard offset<=19 at the store |
| stackoverflow-78208591 | bounds_check | `clamp(ptr:13:0:19)` | guard | 1 | same | as 78196801 (20-byte value) |
| stackoverflow-78236856 | bounds_check | `remat(16:0),clamp(ptr:16:0:16)` | guard | 4 | same | human: compare i with the element count 5 instead of sizeof(a); ePass: derives the same bound (offset<=16 bytes => i<=4) as a guard at the store: equivalent bound, abort instead of skip |
