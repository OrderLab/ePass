Per-dereference cost on 6.12.120 (programs p_deref1 / p_deref4: load a pointer from ctx, read 1 / 4 fields of the object, store the sum to ctx; fixed part = ctx load, ctx store, `w0 = 0`, `exit` = 4 bytecode insns).

| backend | bytecode insns, first access | bytecode insns per extra field | x86-64 insns of the whole JIT image (deref1 / deref4) | x86-64 per extra field |
|---|---|---|---|---|
| A | 3 | 2.0 | 17 / 23 | 2.0 |
| B | 4 | 2.0 | 15 / 21 | 2.0 |
| Bn | 4 | 6.0 | 15 / 33 | 6.0 |
| C | 15 | 15.3 | 39 / 113 | 24.7 |
| Cc | 15 | 15.3 | 32 / 85 | 17.7 |
| D | 21 | 11.3 | 34 / 82 | 16.0 |
| De | 21 | 2.0 | 34 / 40 | 2.0 |
| Ad | 23 | 11.0 | 39 / 86 | 15.7 |
| Ade | 23 | 2.0 | 39 / 45 | 2.0 |
