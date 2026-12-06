# Classes of programs that 7.2.8 accepts and the older kernel rejects

Each cell: instances / distinct programs (an instance is an object of one of the 16 compiler configurations; a distinct program is a distinct (object hash, program name)).
F = feature missing (kfunc, helper, program type, attach target, opcode, CO-RE field, map type, or a policy of the old kernel); V = verifier difference on the same feature set.
Real programs = the real-tool sets (bcc, xdp-tools, xdp-tutorial, libbpf-bootstrap, ePass tests; also scx); selftests = kernel selftests (`st__`).
**V is split in three and the three are never added**: real programs; synthetic witnesses (verifier selftests written in assembly, `st__verifier_*`, where an invalid instruction sits on a path the newer verifier proves dead); other selftests (written in C).
Sources: `results/classified_<ver>.csv` (classification by the old kernel's level-2 log), `results/version_induced_6.12.csv`, `_6.6.csv`. Measured on: the old kernel named in the heading (6.12.120 / 6.6.163 guests) and 7.2.8 (oracle).

## Kernel 6.12

Candidate programs: 596 instances (588 distinct programs): the reference-set list plus the real-tool objects of the 15 other configurations.

| class | real programs | synthetic witnesses | other selftests (C) |
|---|---|---|---|
| F feature missing | 7 / 7 | n/a | 444 / 444 (all selftests) |
| V verifier difference | 63 / 55 | 76 / 76 | 6 / 6 |

### F by reason (6.12)

| reason | real programs | selftests | liftable by a compiler in principle (flag only, not implemented) |
|---|---|---|---|
| kfunc missing | 0 | 300 / 300 | kfunc renamed to _impl in this kernel: 67 |
| program type / attach target / struct_ops member missing | 0 | 40 / 40 |  |
| opcode (load-acquire/store-release or may_goto) | 0 | 15 / 15 | load-acquire/store-release: 15 |
| arena | 0 | 13 / 13 |  |
| new instruction (indirect jump gotox) | 0 | 13 / 13 |  |
| kernel struct / ctx layout or ctx policy | 6 / 6 | 6 / 6 |  |
| map type missing | 1 / 1 | 10 / 10 |  |
| call under lock (newer kfunc/list API) | 0 | 10 / 10 |  |
| policy (helper/timer not allowed for the program type / sleepable) | 0 | 10 / 10 |  |
| CO-RE field absent in the old kernel BTF | 0 | 8 / 8 |  |
| global-function argument tags | 0 | 5 / 5 |  |
| sync/dynptr rule of a newer feature | 0 | 5 / 5 |  |
| opcode (may_goto encoding) | 0 | 5 / 5 |  |
| private stack / stack accounting feature | 0 | 2 / 2 |  |
| BTF feature (type tag / decl tag) not accepted by the old kernel | 0 | 1 / 1 |  |
| BPF_UPTR (user pointer in task local storage) not supported by the old verifier | 0 | 1 / 1 |  |

### V by cluster (6.12)

| cluster | mechanism | real programs | synthetic witnesses | other selftests (C) |
|---|---|---|---|---|
| C-MODRANGE | BPF_MOD/BPF_DIV result range not tracked (x % N used as an index) | 58 / 50 | 48 / 48 | 0 |
| C-BSWAP | BPF_END bitwise tracking | 0 | 9 / 9 | 0 |
| C-BOUNDS | tnum/bounds refinement | 0 | 7 / 7 | 0 |
| C-LINKED | linked-register (id + delta) tracking | 0 | 7 / 7 | 0 |
| C-ARRAYNULL | nullness elided for constant-key array lookups | 0 | 4 / 4 | 0 |
| C-NULLREG | null check written as `if rA == rB` with rB a known-zero register (gcc) | 4 / 4 | 0 | 0 |
| C-TIMER | map value nullness (constant-key lookup elision) | 0 | 0 | 3 / 3 |
| C-VOIDGLOBAL | void global function | 0 | 0 | 2 / 2 |
| C-FRAMES | call-frame limit counts only static-call frames (global subprograms reset it); old limit 8 | 0 | 0 | 1 / 1 |
| C-MUL | BPF_MUL precision | 0 | 1 / 1 | 0 |
| C-FSDIST | u32 fill from a partly STACK_ZERO slot (clang -O0) | 1 / 1 | 0 | 0 |

### Real programs, V and F, per compiler configuration (6.12; instances)

| configuration | V real | F real |
|---|---|---|
| c17-O2 | 8 | 0 |
| c18-O2 | 8 | 0 |
| c19-O2 | 3 | 0 |
| c20-O2 | 2 | 0 |
| c21-O0 | 1 | 0 |
| c21-O1 | 2 | 1 |
| c21-O3 | 2 | 0 |
| c21-Os | 2 | 0 |
| c21-Oz | 3 | 0 |
| c21-v1 | 2 | 0 |
| c21-v2 | 2 | 0 |
| c21-v3 | 2 | 0 |
| gcc-O1 | 8 | 2 |
| gcc-O2 | 8 | 2 |
| gcc-Os | 8 | 2 |
| ref | 2 | 0 |

## Kernel 6.6

Candidate programs: 808 instances (794 distinct programs): the reference-set list plus the real-tool objects of the 15 other configurations.

| class | real programs | synthetic witnesses | other selftests (C) |
|---|---|---|---|
| F feature missing | 37 / 32 | n/a | 587 / 587 (all selftests) |
| V verifier difference | 80 / 71 | 97 / 97 | 7 / 7 |

### F by reason (6.6)

| reason | real programs | selftests | liftable by a compiler in principle (flag only, not implemented) |
|---|---|---|---|
| kfunc missing | 0 | 338 / 338 | kfunc renamed to _impl in this kernel: 59 |
| program type / attach target / struct_ops member missing | 15 / 12 | 47 / 47 |  |
| map type missing | 1 / 1 | 56 / 56 |  |
| opcode (load-acquire/store-release or may_goto) | 0 | 44 / 44 | may_goto (6.6): 31; load-acquire/store-release: 13 |
| policy (kfunc not allowed for this program type) | 15 / 13 | 10 / 10 |  |
| policy (helper/timer not allowed for the program type / sleepable) | 0 | 16 / 16 |  |
| kfunc argument typing (trusted/percpu pointers) | 0 | 15 / 15 |  |
| new instruction (indirect jump gotox) | 0 | 13 / 13 |  |
| CO-RE field absent in the old kernel BTF | 0 | 11 / 11 |  |
| kernel struct / ctx layout or ctx policy | 6 / 6 | 4 / 4 |  |
| map special field / BTF func_info / tail-call-in-callback / rcu feature of a newer kernel | 0 | 8 / 8 |  |
| global-subprog argument tags (arg:nonnull/nullable/trusted/untrusted) and lazy validation not supported by the old verifier | 0 | 5 / 5 |  |
| BTF feature (type tag / decl tag) not accepted by the old kernel | 0 | 5 / 5 |  |
| sync/dynptr rule of a newer feature | 0 | 4 / 4 |  |
| call under lock (newer kfunc/list API) | 0 | 4 / 4 |  |
| private stack / stack accounting feature | 0 | 4 / 4 |  |
| BPF_UPTR (user pointer in task local storage) not supported by the old verifier | 0 | 1 / 1 |  |
| kfunc argument typing (trusted pointers) | 0 | 1 / 1 |  |
| global-function argument tags | 0 | 1 / 1 |  |

### V by cluster (6.6)

| cluster | mechanism | real programs | synthetic witnesses | other selftests (C) |
|---|---|---|---|---|
| C-MODRANGE | BPF_MOD/BPF_DIV result range not tracked (x % N used as an index) | 53 / 45 | 48 / 48 | 0 |
| C-SPILLFILL | spill/fill tracking (6.6 only) | 12 / 12 | 9 / 9 | 0 |
| C-BOUNDS | tnum/bounds refinement | 0 | 14 / 14 | 0 |
| C-OTHER-REAL | real program, mechanism not identified | 11 / 10 | 0 | 0 |
| C-BSWAP | BPF_END bitwise tracking | 0 | 9 / 9 | 0 |
| C-LINKED | linked-register (id + delta) tracking | 0 | 8 / 8 | 0 |
| C-ARRAYNULL | nullness elided for constant-key array lookups | 0 | 4 / 4 | 0 |
| C-SUBREG | alu32/arsh shift value tracking | 0 | 4 / 4 | 0 |
| C-NULLREG | null check written as `if rA == rB` with rB a known-zero register (gcc) | 4 / 4 | 0 | 0 |
| C-TIMER | map value nullness (constant-key lookup elision) | 0 | 0 | 3 / 3 |
| C-VOIDGLOBAL | void global function | 0 | 0 | 2 / 2 |
| C-OTHER | iterator test | 0 | 1 / 1 | 1 / 1 |
| C-FRAMES | call-frame limit counts only static-call frames (global subprograms reset it); old limit 8 | 0 | 0 | 1 / 1 |

### Real programs, V and F, per compiler configuration (6.6; instances)

| configuration | V real | F real |
|---|---|---|
| c17-O2 | 7 | 2 |
| c18-O2 | 7 | 2 |
| c19-O2 | 2 | 2 |
| c20-O2 | 2 | 2 |
| c21-O0 | 8 | 0 |
| c21-O1 | 2 | 3 |
| c21-O3 | 3 | 2 |
| c21-Os | 3 | 2 |
| c21-Oz | 3 | 2 |
| c21-v1 | 3 | 2 |
| c21-v2 | 3 | 2 |
| c21-v3 | 3 | 2 |
| gcc-O1 | 8 | 4 |
| gcc-O2 | 12 | 4 |
| gcc-Os | 11 | 4 |
| ref | 3 | 2 |
