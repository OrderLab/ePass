# Using ePass v2

## Build

```bash
cd core-rs
cargo build --release          # epass-core, epasstool, libepass.a/.so
./scripts/check.sh             # every gate: tests, clippy, no_std, kernel intrinsics, C ABI
MIRI=1 ./scripts/check.sh      # also Miri on epass-core
```

Outputs:

- `target/release/epasstool`: the CLI.
- `target/release/libepass.a` and `libepass.so`: the C ABI for loaders. The header is `epass-core/include/epass.h`.

## epasstool

```text
epasstool <command> [options] <file>

read      lift, run passes and compile; write or print the result
print     print a program (bytecode as assembly, IR as .epir)
lift      lift bytecode to IR
convert   convert IR between .epir text and binary blob
```

**Inputs** are detected from the file contents:

- ELF objects (via libbpf; `-s <name>` selects one program);
- IR blobs (`EPIR` magic);
- dump files (one decimal `u64` per instruction, ending at the first blank line);
- `.epir` text.

**Options:**

| Option | Meaning |
|---|---|
| `--gopt <s>` | global options (below) |
| `--popt <s>` | pass options (below) |
| `--policy <s>` | administrator policy (below); the default is permissive |
| `-P` | `read`: run the passes only and output IR |
| `-s <name>` | the ELF program to process (default: all of them) |
| `-F <fmt>` | output format: `dump` (alias `log`), `raw` (alias `sec`), `asm`, `epir` or `blob`. The default comes from `-o`'s extension, otherwise `dump` for bytecode and `epir` for IR |
| `-o <file>` | write to a file instead of stdout |
| `-q` | don't print the compilation log (stderr) |

**Examples:**

```bash
T=core-rs/target/release/epasstool
$T read -s prog -o out.txt prog.o            # ELF -> dump
$T read -F asm prog.txt                      # dump -> assembly on stdout
$T print prog.o                              # disassemble without compiling
$T read -P --popt '!const_prop' prog.txt     # IR after the passes
$T read --gopt verbose=2 --popt dump_ir prog.txt   # IR in the log
$T lift prog.txt -o prog.epir                # bytecode -> IR text
$T convert prog.epir -o prog.blob            # text <-> blob
$T read prog.epir -o out.txt                 # compile IR text (or a blob)
```

Exit codes:

- 0 on success;
- 1 when compilation fails, including what a loader would treat as fail-open;
- 2 on a usage error.

## Global options (gopt)

Comma-separated `key` or `key=value`. An unknown key is an error.

| Key | Meaning | Default |
|---|---|---|
| `verbose=0..3` | log level: error, warn, info, debug | 1 (warn) |
| `isa=v1..v4` | code generation target, capped at the platform's level | the input's own level for bytecode; the platform's level for IR |
| `ra_colors=4..10` | registers available to the allocator (testing) | 10 |
| `throw_ret=N` | return value of a lowered `throw` | 0 |
| `check` / `nocheck` | post-allocation checker | on in debug builds |
| `verify_each` | validate the IR after every pass | on in debug builds |
| `endian=little\|big` | target byte order | the host's |
| `poison` | every lowered `throw` starts with a load through 0, so a kernel that accepts the program has proven that no guard fires (certificates of the repair driver) | off |
| `norefine` | codegen does not store a range-checked reload of a spilled value back into its slot (ablation) | off |
| `nosubprog` | refuse programs with subprograms instead of compiling them function by function | off |

## Pass options (popt)

Comma-separated items:

- `name` or `name(args)` enables a pass (with arguments);
- `!name` disables it.

You never specify the order: it's fixed by each pass's phase and its after/before constraints.

| Pass | Phase | Default | Notes |
|---|---|---|---|
| `dump_ir` | canonicalize | off | prints the IR into the log at the info level (use `verbose=2`) |
| `frame_align` | canonicalize | on | gcc's over-aligned frame address `(r10 + c) & -2^k` becomes `r10 + (c & -2^k)` |
| `stack_promote` | canonicalize | on | values the program parks in frame slots stay in SSA values (clang `-O0`, gcc partial fills); if ePass then needs spill slots that do not fit, the program is compiled again without it |
| `const_prop` | optimize | on | exact constant folding (RFC 9669 semantics), branch folding |
| `phi` | optimize | on | removes trivial phis |
| `zext_elim` | optimize | on | drops `zext.32` of values whose upper half is already zero, and a narrower extension of a value that already fits |
| `zext_args` | optimize | on | `w = w` before a helper call for a 32-bit size argument whose upper half is not known to be zero (gcc) |
| `ptr_bool` | optimize | on | gcc's branch-free `p != NULL` becomes a branch |
| `ctx_cse`, `ext_cse` | optimize | on | identical context loads (packet pointers) and identical extensions are merged into the dominating one, so the checked copy is the one used |
| `edge_eq` | optimize | on | after `if x == C`, values computed from `x` are folded to constants on that edge; `if p == x` becomes `if p == C` (gcc's null check against a register that holds 0) |
| `undef_init` | optimize | on | an undefined phi input that is read becomes 0 |
| `remat(AT:OPND;...)` | optimize | off | recompute a value from the one the program checked (repair driver) |
| `sdiv_lower` | optimize | on | signed division/remainder for targets below ISA v4 |
| `dce` | optimize | on | mark-and-sweep, including dead phi cycles and unreachable blocks |
| `xadd_dead` | optimize | on | a fetching atomic add whose result is unused becomes a plain atomic add (kernels before 5.12) |
| `clamp(...)` | instrument | off | runtime guards before accesses the verifier cannot prove (repair driver) |
| `divmod_range` | instrument | off | a guard that cannot fire after an unsigned division or remainder by a constant, for verifiers without range tracking for them |
| `loop_counter(N)` | instrument | off | bounds every loop by a counter (narrowing) |
| `forget(...)`, `flip(...)` | instrument | off | verification-cost directives of the search driver `epass-tune` |
| `arena_lower(...)` | finalize | off, loader-only | an arena program on one array map that the loader substitutes for the arena (below) |
| `lower_throw` | finalize | mandatory | `throw` → release outstanding ringbuf reservations, then `ret throw_ret` |

### `arena_lower`: arena programs without an arena

`arena_lower` runs a program that uses a `BPF_MAP_TYPE_ARENA` on a kernel without arena (before 6.9), or in a program
type that cannot call the arena's page kfuncs (they are sleepable before 7.x, so XDP and tc programs cannot allocate).
The loader replaces the arena map by a `BPF_MAP_TYPE_ARRAY` with one entry, `BPF_F_MMAPABLE` and a value of
`size + pad + 4096` bytes, and passes:

```
arena_lower(fd=<map fd>,size=<arena bytes>,pad=4096,hdr=<header offset>[,pages=<arena pages>],alloc=<kfunc id>,free=<kfunc id>)
```

| Option | Meaning |
|---|---|
| `fd` | the map fd that the program's `ld_imm64` instructions of the arena carry (required) |
| `size` | arena bytes: a power of 2 from 4096 to 2^29 (the verifier's limit for a variable map-value offset) (required) |
| `pad` | slack after the arena for constant offsets, 8 to 2^20 (default 4096) |
| `hdr` | offset of the allocator header, 8-aligned, in `[size + pad, size + pad + 4056]` (default `size + pad`) |
| `pages` | pages the allocator may hand out, 1 to `size / 4096` (default `size / 4096`): the arena map's own size when the loader rounded `size` up to a power of 2 |
| `alloc`, `free` | BTF ids of the calls to lower as `bpf_arena_alloc_pages` / `bpf_arena_free_pages` (decimal or `0x`); a loader on a kernel without these kfuncs relocates the calls to `0x7ffffff1` / `0x7ffffff2`. Without them the calls stay. |

Value layout: `[0, size)` the arena (globals at their arena offsets), `[size, size + pad)` slack, at `hdr` the header
`u64 bump, u64 freelist (gen << 32 | page offset), u64 n_alloc, u64 n_free, u64 n_fail`. The loader copies the arena's
globals to their arena offsets and sets `bump` to the first free page after them. Page 0 is never handed out: `bump` is
at least 4096, an empty free list is offset 0, and a free of a pointer into page 0 is ignored.

What the pass does:
- every arena value becomes a 32-bit offset from the arena start: `addr_space_cast` (either direction) becomes `w = w`,
  an arena global's `ld_imm64` its offset, NULL stays 0;
- a dereference `[b + k]` of `s` bytes becomes `[heap + (b & (size - 1)) + k]` when `0 <= k <= pad - s`, else
  `[heap + ((b + k) & (size - 1))]`, with `heap = ld_imm64 map_value(fd, 0)`; atomics mask to a multiple of their size;
- the two kfunc calls become inline code on the header: one page from the free list (`cmpxchg`, 4 tries), else
  `fetch_add` on `bump`; a free zeroes each page with `bpf_probe_read_kernel(page, 4096, NULL)` (a failed read
  clears its destination: one helper call for the verifier, where a loop of 512 stores per page cost too much
  verification work), links the pages and pushes the run (4 tries). A program that frees pages therefore needs
  CAP_PERFMON for the helper, and lockdown of kernel reads refuses it;
- the allocator's arguments go through a stack slot that an atomic add of 0 makes unknown to the verifier, so that the
  inline code does not make the program's own values precise (a kfunc call does not either).

Limitations:
- pointers the program stores are offsets: user space reads them as offsets into the map value, not as addresses;
- an access out of bounds wraps around inside the arena instead of faulting; a page that was never allocated (or was
  freed) is ordinary map memory: a store to it is kept and a later load reads it back (natively the store is dropped
  and the load reads 0); a freed page is zeroed when it is freed, so it reads 0 until something writes it;
- a page kfunc call must pass the arena map itself (`&arena`, an `ld_imm64` of the map, also through a phi) as its
  first argument, as the verifier requires natively; any other value (another map, a map pointer read from memory)
  makes the pass fail, and the loader fails the load;
- fixed-address allocation (`addr != 0`) returns NULL; a free releases at most 16 pages (the rest leak and count in
  `n_fail`) and ignores a pointer into page 0; the first word of a page on the free list holds the list link (native
  arena: a freed page reads 0);
- verification cost: the verifier follows the inline allocator at every call; a constant-bound loop around allocation
  calls costs about 600 processed instructions and 14 pending states per iteration, so it is refused after a few
  hundred iterations (`The sequence of 8193 jumps is too complex`) where the native program loads;
- a misaligned atomic on arena memory is rounded down to its size;
- arena kfuncs other than these two are not lowered; a value that may be an arena pointer or another pointer on
  different paths, an arena pointer reloaded from a stack slot without a new cast, or one that a subprogram receives
  in kernel form and dereferences without casting it (functions are compiled one at a time) is left alone (the
  verifier rejects the dereference); clang casts `__arena` pointers in the function that dereferences them;
- **loader-only**: the kernel host refuses it (`-EPERM` for a loader that asks for it; a policy that forces it is
  invalid), because only the loader can replace the map before `BPF_PROG_LOAD`.

## Administrator policy

Comma-separated items:

| Item | Meaning |
|---|---|
| `mode=off\|optin\|always` | ePass never runs / runs when the loader asks or a pass is forced / runs on every program |
| `user_popt=0\|1` | loaders may pass popt |
| `ir=0\|1` | loaders may submit IR instead of bytecode (user space only: the kernel takes bytecode only and refuses a policy that names `ir`) |
| `ecall=0\|1` | allow ePass-internal calls in IR |
| `+name[(args)]` | force a pass |
| `-name` | deny a pass |
| `name(args)` | admin default arguments |

Loader-only passes (`arena_lower`) cannot be forced or given arguments by the kernel's policy, and a loader that asks the
kernel for one gets `-EPERM`.

How the policy and the loader's popt combine:

| Admin | Loader silent | Loader `name(args)` | Loader `!name` |
|---|---|---|---|
| forced | on, with the admin's args | `-EPERM` | `-EPERM` |
| denied | off | `-EPERM` | off |
| allowed | default | on, with the loader's args | off |

**Failure:**

- Bytecode input where every pass is optional fails open: the original program is loaded and the error is logged.
- IR input (user space), or any forced pass, fails closed: the load is rejected.
- An interrupt (a fatal signal in the kernel) always rejects.

## libbpf (userspace and kernel mode)

`third-party/ePass-libbpf` (branch `refactor/kernel`) links `libepass.a` and runs ePass in `bpf_object_load_prog` before each load:

```bash
cd third-party/ePass-libbpf/src && make -j     # builds core-rs/epass-capi too
sudo LIBBPF_ENABLE_EPASS=1 \
     LIBBPF_EPASS_GOPT='verbose=2' \
     LIBBPF_EPASS_POPT='!zext_elim' \
     LIBBPF_LOG_LEVEL=2 \
     ./my_loader prog.o
```

- `func_info` and `line_info` are remapped through ePass's offset map.
- `LIBBPF_EPASS_POPT_<program name>` overrides `LIBBPF_EPASS_POPT` for that program.
- `LIBBPF_EPASS_DUMP_DIR=<dir>` writes `<object>__<program>.in.bin`, `.out.bin` and `.offsets` for each program ePass compiles.
- With `LIBBPF_ENABLE_AUTORELOAD=1`, a verifier rejection of ePass's output retries with the original instructions and records.

**Kernel mode** (only on a kernel with the in-kernel integration, branch `linux-6.12-epass` of ePass-kernel; the default, unmodified Linux 6.12.120 rejects `BPF_F_EPASS`). Add `LIBBPF_EPASS_KERNEL=1` and libbpf doesn't run ePass itself. It loads with `BPF_F_EPASS` and passes `LIBBPF_EPASS_GOPT`/`LIBBPF_EPASS_POPT` in the new `BPF_PROG_LOAD` fields. The kernel then runs ePass on the bytecode under its policy and remaps func_info and line_info itself; see [kernel/README.md](../../kernel/README.md).

- Programs can also set the options directly: `bpf_prog_load_opts` has `epass_gopt` and `epass_popt`. The kernel takes bytecode only; the ePass IR is a user-space format: compile an IR blob to bytecode in user space first (`epass_compile()` of `libepass`, or `epasstool read`).
- ePass-bpftool works in both modes through the same variables, e.g. `LIBBPF_ENABLE_EPASS=1 LIBBPF_EPASS_KERNEL=1 bpftool prog loadall prog.o /sys/fs/bpf/p`.
- The same kernel takes verifier hints (`CONFIG_BPF_HINTS`): `bpf_prog_load_opts` has `hint_info`, `hint_info_cnt` and `hint_info_rec_size` (records `struct bpf_hint_info`, CAP_BPF). When the kernel's ePass rewrites the program, its `GENERALIZE` records are dropped and its contracts move to the new function starts; see [kernel/README.md](../../kernel/README.md#verifier-hints).

**Hints in the object.** The object loader reads an object's `.epass.hints` section (written by `epass-tune --records`, above) when it opens the object, and sends the records with the program; nothing else is asked of the loader:

- Each record is placed where its function lands in the program being loaded, with the arithmetic libbpf uses for line info, and checked against the instruction there (in range, not the second half of an `ld_imm64`, same opcode and registers as when it was made); a record that fails the check is dropped with a warning.
- A load that fails with records is repeated once without them (debug message): an unmodified kernel answers `-E2BIG`, a loader without CAP_BPF `-EPERM`, a wrong record can make the verifier fail. Records never make a program fail that loads without them. Without a section, or without records for a program, the load is unchanged.
- A malformed section is a warning and is ignored; the object still opens. `LIBBPF_EPASS_HINTS=0` ignores the section.
- With the user-space hook (`LIBBPF_ENABLE_EPASS=1`), records go with the original program only: when ePass rewrites the program they are not sent, since they name registers and instructions it no longer has (contracts too, which the kernel would move instead); when ePass keeps the original, or `LIBBPF_ENABLE_AUTORELOAD=1` goes back to it, they are sent. With `LIBBPF_EPASS_KERNEL=1` they are sent and the kernel drops or moves them when it rewrites.
- `bpf_program__hint_info()` returns the records libbpf placed for the last load; `bpf_program__set_insns()` drops a program's records. The light skeleton (`bpf_object__gen_loader`) does not send them.

## Repair and search drivers (`epass-repair`)

Both drivers load programs with `BPF_PROG_LOAD`, so they need root and should run
in a test machine or guest. They take one program of an object (`-p PROG`).
libbpf relocates the program; ePass then compiles it with what the libbpf hook
tells it, including the prototype of every kfunc the program calls, read from
the running kernel's BTF (`/sys/kernel/btf/vmlinux`). A kfunc in a module's BTF
stays a call of unknown signature, and the drivers pass no `fd_array`, so the
kernel refuses a program that calls one.

**`epass-load`** loads a program through the default pipeline. If the verifier
rejects it, the driver parses the log, plans directives for `remat`, `clamp` or
`loop_counter`, recompiles and loads again, for up to `-r` rounds.

```sh
sudo core-rs/target/release/epass-load -p PROG --tsv obj.o
```

- The result line says whether the program loaded, after how many rounds, with
  which popt, and whether the repair is *narrowing*. A narrowing repair can
  change a valid execution: `loop_counter`, `clamp` with `narrow` or a lower
  size bound, and any guard whose bound comes from the failing verifier state
  but sits in a function that several call paths enter. Every other repair
  either computes the same values (`remat`) or adds a guard that fires only
  where the guarded access would have been outside the bound the verifier
  needs.
- `--apply POPT` compiles once with exactly that popt and loads once. With
  `--poison`, every lowered trap starts with a load through 0, so a kernel that
  accepts the result has proven that no guard can fire. Loading the poisoned
  variant on a kernel with a stronger verifier is how a guard is certified.
- `--ranges FILE` gives the planner the value ranges a newer verifier holds for
  the original program (one line `AT REG UMIN UMAX SMIN SMAX` per instruction
  and register, from its level-2 log). They are used for instructions of the
  main function only.
- `--raw` loads the original without ePass; `--run` test-runs the loaded
  program on given inputs.

**`epass-tune`** treats the verifier's processed-instruction count as a cost
and searches for `forget` and `flip` directives that lower it. It compiles,
loads, reads the count and keeps the directives that pay, within a budget of
loads (`-b`) and seconds (`-s`).

```sh
sudo core-rs/target/release/epass-tune -p PROG -b 400 -s 240 --diff obj.o
```

- Output: `SUMMARY` (processed instructions of the original, the baseline and
  the best result), `BESTPOPT` (the directives to pass as popt), and with
  `--diff` a test-run comparison of the result against the original.
- The base pipeline of the search is `!phi` (`-P` changes it).
- A result is tied to one kernel version: the same directives can cost more on
  another verifier.

**`epass-tune --records`** runs the same search over *verifier hint records*
instead of rewrites, on a kernel with the hint channel (`CONFIG_BPF_HINTS`,
ePass-kernel branch `linux-6.12-epass`). The program that is loaded stays the
original bytecode: every `forget` candidate (a register at the first instruction
of a join block) becomes a `BPF_HINT_GENERALIZE` record at that instruction, and
the kernel's verdict and processed count decide what is kept. Only lifting is
needed, no code generation, so it also works for programs ePass cannot compile.

```sh
sudo core-rs/target/release/epass-tune --records -p PROG -b 400 -s 240 --write-hints obj.hinted.o obj.o
core-rs/target/release/epass-tune --show-hints obj.hinted.o
```

- Search: one load with a full-range record at every provably-scalar, non-loop
  candidate; each candidate alone (a value the passes prove below 2^32 is also
  tried with the range [0, 2^32-1] when its full-range record does not pay); the
  best 24 gains combined; each kept record refined (the 2^32 range in its place,
  then full-range records for r1 to r5 at the same instruction, as the helper
  call of the `rand` idiom clobbers them); then minimized within 2 %. `-b`, `-s`,
  `--gain`, `--no-min`, `--no-loops`, `-P` as for the rewrite search; stack slots
  are not searched (the candidate list names registers only).
- Output: `TRIAL` lines, `SUMMARY` (`mode=records`: processed count of the
  original and of the best record set, records, loads, wall time), `KEPT` (the
  candidates and variants kept) and one `HINT` line per record: program,
  function, offset in the function, kind, location, ranges, the instruction it
  was made for, and its index in the program as the driver loaded it.
- On a kernel without the channel the mode says so and exits with status 3; when the kernel refuses the original
  program before the verifier runs (for example a `struct_ops` program, whose attach target the drivers do not
  set up), it says so and exits with status 4.
- `--write-hints OUT` writes a copy of the object with the program's records in
  its `.epass.hints` section; records of other programs already in the section
  are kept, so run it once per program, each time on the previous output, and a
  program for which nothing pays loses its records. `--hints-blob FILE` writes
  the section's bytes instead, for `llvm-objcopy --add-section
  .epass.hints=FILE`. `--show-hints` prints a section; `--set-hints FILE`
  replaces it from that text form (no kernel needed for either).
  `--all-candidates` skips the search and makes every candidate a record (a test
  of where records land in the loaded program).
- The section (format: `core-rs/epass-repair/src/hints.rs`) keys a record by main
  program, function (its ELF symbol, the program's own name for the entry
  function) and instruction offset inside that function, so a loader can place
  it wherever it puts the subprogram; each record also names the opcode and
  registers of its instruction, and libbpf drops a record that does not match.
- Records are found on one kernel for one build of the object. On another
  verifier or another build they can stop helping; libbpf then drops or the
  verifier ignores them, and a load that fails with them is repeated without.

## Tests

| Where | What |
|---|---|
| `epass-core` unit tests | containers, the log, the sequentializer (exhaustive), the disassembler, … |
| `epass-std/tests/ir.rs` | construction, the validator, text and blob round trips, blob mutation, allocation failure |
| `epass-std/tests/lift.rs` | the lifter per opcode family, value facts, the counted-loop bound, all of Falco, a 120k-block CFG on a 16 KB stack |
| `epass-std/tests/passes.rs` | the policy table, pass order, every pass |
| `epass-std/tests/semantic.rs` | the interpreter oracle: the defect regression set, 10,000 random programs × `ra_colors` {10, 6, 4}, Falco (≥ 337/339, the frame invariant, no new uninitialized-register reads) |
| `epass-std/tests/structural.rs` | the whole pipeline on a 16 KB stack; allocation failure at every point; interrupt at every yield; heap, time and instruction limits; 200k instructions in under 5 s; memory |
| `epass-capi/tests/abi.rs` | the C ABI: dispositions, policy, IR input, facts callbacks, OOM sweep, leaks |
| `epass-capi/tests/c/smoke.c` | `epass.h` + `libepass.a` from C (run by `check.sh`) |
| `epasstool/tests/cli.rs` | every command and input kind, the Falco corpus, every `bpftests/*.c` built with clang |
| `epass-repair/tests/hints.rs` | the `.epass.hints` format (round trip, layout, malformed input), the ELF writer (libbpf opens the result), function names through `.BTF.ext`, record placement under different subprogram layouts, candidates of a program code generation refuses |
| `third-party/ePass-libbpf/tests/epass-hints/run.sh` | libbpf's side without a kernel (light-skeleton load): every record of every called function placed on its instruction in three programs with different layouts, the `llvm-objcopy` route, malformed and switched-off sections, `bpf_program__set_insns` |
