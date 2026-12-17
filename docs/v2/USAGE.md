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
| `msan[(args;indep=0\|1)]` | canonicalize | off | a read of a stack byte the function has not written throws; static where it can, a shadow in an ePass frame slot otherwise ([MEMCHECK.md](MEMCHECK.md)) |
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
| `optimize_compaction` | optimize | off | `(x << 32) >> 32` (64-bit, logical) becomes `w = w` |
| `dead_loads` | optimize | off | after `dce`, deletes loads whose value nothing uses (and the address arithmetic left unused) |
| `clamp(...)` | instrument | off | runtime guards before accesses the verifier cannot prove (repair driver) |
| `helper_check(...)` | instrument | off | run-time checks of helper arguments (not NULL, size range) and return values (errno or length range) against the helper's prototype; cooperative, or independent with `indep` ([VALIDATION.md](VALIDATION.md)) |
| `ret_range(...)` | instrument | off | the program's return value lies in the range of its program type and attach type; cooperative, or independent with `indep` ([VALIDATION.md](VALIDATION.md)); a function that returns no value (`ret undef`) gets no check |
| `assert(at=..,reg=..,umin=..,...)` | instrument | off | user-given value constraints at an instruction; cooperative, or independent with `indep` ([VALIDATION.md](VALIDATION.md)) |
| `pointer_check[(null;stack;map;map=IMM:SIZE;indep=0\|1;form=mask)]` | instrument | off | NULL checks of nullable pointers before arithmetic and dereference; stack accesses within the frame and map value accesses within `value_size`; cooperative guards (default), independent guards (`indep=1`) or masks ([MEMCHECK.md](MEMCHECK.md)) |
| `divmod_range` | instrument | off | a guard that cannot fire after an unsigned division or remainder by a constant, for verifiers without range tracking for them |
| `loop_counter(N)` | instrument | off | bounds every loop by a counter (narrowing) |
| `forget(...)`, `flip(...)` | instrument | off | verification-cost directives of the search driver `epass-tune` |
| `div_by_zero[(mod=1)]` | instrument | off | a division (and with `mod=1` a modulo) by zero stops the program (see [Execution budget and division checks](#execution-budget-and-division-checks)) |
| `insn_budget(limit=N,fd=F,at=S,indep=0\|1)` | instrument | off | stops an execution after `N` counted instructions; with `fd` the count spans a tail-call chain (see below) |
| `jmp_complexity(limit=N,fd=F,at=S,indep=0\|1)` | instrument | off | the same, counting executed branch instructions (default `N` = 100) |
| `heap_asan(...)` | instrument | off | address sanitizer for BPF arena memory, shadow in the arena itself (enforcement; see [below](#arena-sanitizer-heap_asan)) |
| `arena_lower(...)` | finalize | off, loader-only | an arena program on one array map that the loader substitutes for the arena (below) |
| `lower_throw` | finalize | mandatory | `throw` → release what the function holds there (ringbuf reservations, open-coded iterators, ringbuf dynptrs, the spin lock, RCU and no-preemption sections), then `ret throw_ret`; a throw that holds a reference ePass cannot release (socket lookup, `bpf_kptr_xchg`, `KF_ACQUIRE` kfunc) is refused |

### `arena_lower`: arena programs without an arena

`arena_lower` runs a program that uses a `BPF_MAP_TYPE_ARENA` on a kernel without arena (before 6.9), or in a program
type that cannot call the arena's page kfuncs (they are sleepable before 7.x, so XDP and tc programs cannot allocate).
The loader replaces the arena map by a `BPF_MAP_TYPE_ARRAY` with one entry, `BPF_F_MMAPABLE` and a value of
`size + pad + 4096` bytes, and passes the options below (ePass-libbpf does both under `LIBBPF_EPASS_ARENA`, see
[arena support](#arena-support-arena_lower-heap_asan)):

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
- an `addr_space_cast` of a pointer that is provably not an arena value is refused (the pass fails and names the
  instruction): through phis and constant offsets, an `ld_imm64` of another map's value or of another map (a `.bss`
  variable, for instance), the frame, the context, or a helper's pointer result. Natively such a cast names an arena
  page that nothing backs (accesses fault and are dropped); lowered, the pointer's low 32 bits would be an offset into
  the heap. Values of unknown origin (loaded from memory, a subprogram's arguments) are cast as before;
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

## Arena sanitizer (`heap_asan`)

`heap_asan` checks every access through a BPF arena pointer against a shadow map that lives in the program's own arena,
interposes the program's object allocator (redzones, a quarantine of freed objects, double and invalid free), and tracks
the pages of `bpf_arena_alloc_pages` / `bpf_arena_free_pages`. It is an enforcement pass: a program without errors behaves
as before; on the first error it records a report in the arena and aborts (`throw`: the program, or the subprogram the
error is in, returns `throw_ret`), or records and goes on (`mode=report`). The loader must enlarge the arena and
initialise the sanitizer regions before the program runs (the ePass libbpf does this for `LIBBPF_EPASS_ASAN=1`); the pass
only adds code. Its accesses are ordinary arena accesses, so it composes with a lowering of the arena that runs after it.

```
heap_asan(sh=<off>,hdr=<off>,ulo=<u32>[,lim=<bytes>][,uhi=<u32>][,alloc=@<insn>:<arg>,free=@<insn>:<arg>]
          [,skip=@<insn>[,@<insn>...]][,rz=16][,q=64][,ncpu=1][,mode=throw|report][,elide=1]
          [,palloc=<btf id>,pfree=<btf id>][,glob=<bytes>][,fd=<arena map fd>])
```

| Option | Meaning |
|---|---|
| `sh`, `hdr` | arena offsets of the shadow and of the header page (required) |
| `ulo` | `(u32)` of the arena's user address (`user_vm_start`); 0 when the arena is lowered |
| `lim` | bytes of arena the shadow covers, from offset 0; an access at an offset `>= lim` is reported without reading the shadow. Without it there is no such compare |
| `uhi` | `user_vm_start >> 32`: check at every `addr_space_cast(p, 0, 1)` that `p == 0` or `p >> 32 == uhi` |
| `alloc=@I:A` | the object allocator: the function starting at instruction `I` of the program as given to ePass (libbpf's relocated program: main first, then the subprograms it appended), with the size in argument `A` (1..5) |
| `free=@I:A` | its free, the pointer in argument `A` |
| `skip=@I,...` | functions left alone (the allocator and what it calls) |
| `rz` | redzone bytes before and after each object (multiple of 8, 8..256) |
| `q`, `ncpu` | quarantine slots per CPU (at most 65536; `0`: free at once) and number of per-CPU rings (1..504) |
| `elide` | `0` checks every access; `1` skips the checks of E1 a constant address inside the globals (needs `glob`), E2 a granule already checked through the same base in an extended basic block, E3 a constant offset inside an object just allocated (after the program's own NULL check of it) |
| `palloc`, `pfree` | btf ids of the two arena page kfuncs (the sentinels `0x7ffffff1`, `0x7ffffff2` of a lowered program are always recognised) |
| `glob` | end offset of the arena globals: E1 takes a constant address in `[0, glob)` as a global |
| `fd` | the arena map's fd in the program's `ld_imm64` instructions: only map values of this map are arena globals (E1, and no NULL test). Without it every `ld_imm64` map value counts as one, so E1 may skip a constant-offset access through a cast of another map's value (a program bug). Such a cast gets no upper-bits check either way (the verifier refuses a shift of the map-value pointer); the accesses through it are checked |

**Memory.** One shadow byte per 8-byte granule, at `ulo + sh + ((p - ulo) >> 3)` for the kernel-form address `p`:
`0x00` addressable, `0xF1` never allocated, `0xFA` redzone, `0xFD` freed, `0xF8` sanitizer memory. The loader writes
`0xF1` everywhere, `0x00` over the globals and `0xF8` over the shadow, header and quarantine. The header page at `hdr`:
`u64 count, first_kind, first_pc, first_addr` at offsets 0..31, the per-CPU quarantine cursors (`u64`) at
`hdr + 64 + 8*cpu`, the quarantine rings (`q` entries of 8 bytes per CPU, 0 = empty) at `hdr + 4096`.

**Reports.** `count` counts violations (not atomically); the first one leaves `first_kind`, `first_pc` (the instruction
index in the program as given to ePass) and `first_addr` (the arena offset of the access; the pointer for kind 3):

| `first_kind` | Meaning |
|---|---|
| `0x01` | NULL dereference |
| `0x02` | address outside the shadowed arena (`lim`): wild pointer |
| `0x03` | upper 32 bits wrong: a wild user pointer at a cast (`uhi`), or a constant offset of 4 GiB or more (the `+2^32` alias, which native arena arithmetic drops) |
| `0xF1`, `0xFA`, `0xFD`, `0xF8` | the shadow byte: never allocated, redzone (out of object), use after free, sanitizer memory |
| `0x10`, `0x11` | double free, invalid free |
| `+0x100` | the access was a store |

**Allocator interposition.** At each call of `alloc` in an instrumented function the size `n` becomes
`round8(n) + 2*rz`; if the result `c` is not NULL, `n` is stored at `c` (a u64), `[c, c+rz)` and the right redzone are
poisoned, the object unpoisoned, and the program gets `c + rz`. At each call of `free(p)`: `p == NULL` goes to the real
free; a shadow byte `0xFD` at `p` is a double free; another nonzero byte, or a byte before `p` that is not `0xFA`, an
invalid free (the free is skipped); otherwise the chunk is poisoned `0xFD` and `c = p - rz` replaces the oldest entry of
the current CPU's ring; a replaced entry is handed to the real free (with the other arguments of the call being
interposed). The allocator must honour its size argument, return the chunk (or 0), and be a function of its own;
clang drops the size argument of a `static` function whose callers all pass the same constant, so declare it global
(BPF global functions take and return scalars: pass pointers as `u64`).

**Report mode and verification.** In a loop the verifier iterates to a fixed point (one with a `may_goto` or a kfunc
call, such as `bpf_for`), report-mode checks are branch-free (flags, the record of a violation that is not the first goes
to scratch words at `hdr + 40`): a violation path that rejoined the program would leave different values in registers and
spill slots, which the verifier compares at every pruning point there, and the loop would not converge. Elsewhere report
mode branches like throw mode. Under lowering, a branch-free check compares the 32-bit offset with `lim`, as native arena
arithmetic does, so report mode inside such a loop misses a non-constant offset of 4 GiB or more that throw mode catches
(a constant one is kind 3 in both modes). `skip` must name every function that walks the allocator's own structures
through freed objects (a heap reset that follows the free lists, for instance): such a read of a quarantined or freed
chunk is reported.

**Assumptions and limits.** Objects are rounded up to 8 bytes and accesses are assumed naturally aligned (one shadow
byte per access, no check of the access's last byte; E2 takes each base as 8-aligned). Shadow ranges are written with
8-byte stores; a range whose length is known only at run time (the free of an object, a page count that is not a
constant) is written by a bounded loop that covers objects up to 4 KiB at an alloc,
the first 1 KiB of a chunk at a free (the rest of a larger freed object stays addressable until it is reused) and up to
256 pages per call. A pointer is checked when it is derived, in the same function, from an `addr_space_cast(.,0,1)` (clang
casts before every arena access). NULL plus a variable index is caught only when `ulo != 0` (`lim` traps it); with
`ulo == 0` the base of each access is compared with 0. In a subprogram, an error returns `throw_ret` from that
subprogram and its caller continues (the error is recorded). The counter is not atomic.

## Execution budget and division checks

These passes stop a program (`throw`, lowered to `ret throw_ret`) when a
property fails at run time. The stopped program returns the gopt `throw_ret`
(default 0); some program types allow only other values (cgroup `sock_addr`
hooks and `lsm_cgroup` return 1), so pick `throw_ret` for the type.

**`insn_budget(limit=N,fd=F,at=loops|joins|blocks,indep=0|1)`**, all optional
(`limit` 1 to 2^40, default 1,000,000; `at` default `loops`; `indep` default 1
with `fd`, 0 without).

* *Property.* A run is stopped at the first check at which its count exceeds
  `N`. The count is of IR instructions (non-phi instructions, a call counts 1),
  charged when a region is entered with the weight of the region's heaviest
  path, so a run is charged at least what it executes. Checks sit at the
  entry and at every loop header (`loops`: the target of every retreating
  edge, also in an irreducible graph), also at every join (`joins`), or at
  every block (`blocks`, an exact count).
* *Storage.* Without `fd` the counter is a frame slot of each function: the
  budget holds per activation of a function (a callee, a callback and each
  tail-called program have their own). With `fd`, a `BPF_MAP_TYPE_PERCPU_ARRAY`
  (key 4 bytes, value at least 8, 1 entry) carries the count of the current
  execution from one program of a tail-call chain to the next: the main
  function starts its counter from element 0, stores it back before
  `bpf_tail_call`, and stores 0 before every exit, which is where a new
  execution starts. Subprograms and callbacks keep a frame counter (they may
  run under the caller's spin lock, where the lookup helper may not be
  called). Every program that shares the map must be instrumented with it.
  The map has to come from the loader: ePass-libbpf creates one per process
  when `LIBBPF_EPASS_BUDGET=<N>` is set (reused from, or pinned at,
  `LIBBPF_EPASS_BUDGET_PIN=<path>`), appends `insn_budget(limit=N,fd=..)` to
  every program's popt, and skips `struct_ops` programs (some lack
  `bpf_map_lookup_elem`). Without loader help, create the map yourself
  (`bpftool map create /sys/fs/bpf/b type percpu_array key 4 value 8 entries 1 name b`)
  and pass its fd. In the kernel host only the frame-slot mode is useful (an
  administrator cannot name a loader's fd).
* *Form of the checks.* *Cooperative* (`indep=0`, default without `fd`): the
  counter itself is compared. Where the verifier knows the count (a loop it
  unrolls) it decides the compare and deletes a check it proves never fires:
  free at run time, and only as good as the verifier's model (defence against
  runaway programs, not against verifier errors). *Independent* (`indep=1`,
  always with `fd`): the compare is made on a copy passed through `forget`'s
  xor idiom with a never-written slot (needs a privileged load), or on the
  count from map memory; the verifier cannot decide it, so it always
  executes. A function with a `may_goto` or kfunc call (loops the verifier
  proves by convergence, where it does not count iterations) always gets
  independent checks.
* *Static discharge.* Without `fd`, a loop-free function whose heaviest path is
  within `N` gets no instrumentation.
* *Callees.* A `throw` in a bpf-to-bpf callee or a callback returns
  `throw_ret` from that callee only; the callee's counter is its own, so the
  caller continues with `throw_ret` as the call's result and stops only on
  its own count (a subprogram that may return a non-scalar gets no check).
* *Not covered.* Time inside helpers and kfuncs; the pass's own instructions,
  phi copies and spill code; a loop that runs entirely where a reference or a
  lock may be held (spin-lock, RCU or preemption sections, after a kfunc call
  other than the iterator and dynptr kfuncs, after a socket lookup, ringbuf
  reservation or `bpf_kptr_xchg`): a `throw` there would be rejected, so those
  heads are charged but not checked, and the next check outside stops the
  run. A check in an open-coded iterator loop (`bpf_for`) is placed, and the
  verifier rejects the program (unreleased iterator) until `lower_throw`
  destroys live iterators; in a subprogram that may return a non-scalar, no check (the caller
  would go on with `throw_ret` as a pointer); with `fd`, a program that leaves
  through `bpf_throw` or through a `throw` inserted by a later pass does not
  reset the count, and a program that interrupts another on the same CPU
  shares and resets it.
* *Bound.* The administrator's (or loader's) `N`; the region weights are
  static facts of the code.

**`jmp_complexity(...)`** takes the same options (default `limit=100`) and
counts executed basic blocks, i.e. branch instructions (a jump to the next
block counts although code generation drops it).

**`div_by_zero`** / **`div_by_zero(mod=1)`**: before every unsigned or signed
division (and with `mod=1` modulo) whose divisor can be 0, `if divisor == 0
throw`, compared at the width of the operation (a 32-bit division by a value
whose low half is 0 is a division by zero). BPF defines `x / 0 = 0` and
`x % 0 = x`, so this narrows the program to the behaviour its author most
likely expected. *Discharged:* a constant non-zero divisor, and a divisor that
a dominating branch compared with 0 (at the same or a narrower width) when the
division lies on the non-zero edge. The bound is a fixed fact (0).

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
- An object with an arena map: `LIBBPF_EPASS_ARENA` and `LIBBPF_EPASS_ASAN` run `arena_lower` and `heap_asan` ([arena support](#arena-support-arena_lower-heap_asan)).
- `LIBBPF_EPASS_TIMING=1` prints one line on stderr per program load (with ePass on or off, so the same loader gives the baseline): the cost of the load, see [Timing](#timing).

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

### Arena support (`arena_lower`, `heap_asan`)

`arena_lower` turns a `BPF_MAP_TYPE_ARENA` into one array map (kernels without arena, program types that may not use it), and `heap_asan` checks arena accesses against a shadow kept in the arena. Both need the loader, which replaces or enlarges the arena map before the programs are loaded and writes the passes' options. ePass-libbpf does this for an object that declares an arena map, under these variables (read by `bpf_object__load()`):

| Variable | Meaning | Default |
|---|---|---|
| `LIBBPF_EPASS_ARENA=native\|lower\|auto` | keep the arena / replace it by `arena_lower`'s array map / lower only if creating the arena fails | `native` |
| `LIBBPF_EPASS_ASAN=1` | `heap_asan` on every program that uses the arena | off |
| `LIBBPF_EPASS_ASAN_MODE=throw\|report` | on a violation, record and `throw` (the program returns `throw_ret`) / record and continue | `throw` |
| `LIBBPF_EPASS_ASAN_ALLOC=<func>:<arg>` | the program's object allocator and the argument (1..5) holding the size | page level only |
| `LIBBPF_EPASS_ASAN_FREE=<func>:<arg>` | its free function and the argument holding the pointer | page level only |
| `LIBBPF_EPASS_ASAN_SKIP=<func>[,<func>]` | functions not instrumented | none |
| `LIBBPF_EPASS_ASAN_RZ`, `_Q`, `_NCPU` | redzone bytes (multiple of 8, at most 256), quarantine slots per CPU (at most 65536), CPUs (at most 504) | 16, 64, possible CPUs |
| `LIBBPF_EPASS_ASAN_ELIDE=0\|1` | elision of redundant checks | 1 |
| `LIBBPF_EPASS_ARENA_MAX=<bytes>\|strict` | largest lowered arena, at most 2^29 (the verifier bounds a variable map-value offset by 2^29); a declared arena that does not fit is capped with a warning; `strict`: the load fails with `-E2BIG` instead (limit 2^29) | 2^28 |

Unset, or for an object without an arena map, nothing changes. `native` without `LIBBPF_EPASS_ASAN=1` is the same as unset. An invalid value fails the load with `-EINVAL`.

**What the loader does, in order:**

1. **Relocation.** With `lower` or `auto`, a call to `bpf_arena_alloc_pages` or `bpf_arena_free_pages` that the kernel cannot resolve (both are `__weak` in the selftest headers, so libbpf would otherwise turn the call into the invalid helper call `2002000000 + extern index`) becomes a kfunc call with the id `0x7ffffff1` or `0x7ffffff2`. A kernel that has the kfuncs gives their real ids. The user-space hook's kfunc facts give both kfuncs, by either id, the signatures `{5 arguments, scalar}` and `{3 arguments, void}`.
2. **Map creation.** Page 0 of the arena is reserved, so that arena offset 0 is only ever `NULL` (in the offset form of `arena_lower` a pointer is its offset, and natively, with a 4 GiB-aligned `user_vm_start`, the kernel form of a pointer is its offset too): the globals (`.addr_space.1`) start at arena offset 4096 (relocation adds 4096 to every global's address), and nothing is ever allocated in page 0. `native` creates the arena with one more page than declared (the capacity stays the same; an arena that cannot grow, 4 GiB or ending at a 4 GiB boundary, gives up one page instead), populates page 0 through its mapping so that the kernel's page allocator never returns it, and enlarges it for the sanitizer (below). `lower` creates, on the arena's file descriptor, a `BPF_MAP_TYPE_ARRAY` with one entry, `BPF_F_MMAPABLE`, value size `size + 4096 + 4096`, where `size` is the next power of two at or above the arena's bytes plus page 0 (plus the sanitizer's regions), at most `LIBBPF_EPASS_ARENA_MAX`:

   ```
   [0, size)               arena offsets 0..size-1: page 0 reserved, the globals from offset 4096
   [size, size+4096)       slack for constant offsets
   [size+4096, +4096)      allocator header: u64 bump, u64 freelist, u64 n_alloc, u64 n_free, u64 n_fail
   ```

   `bump` starts so that the heap has the declared arena's capacity (the declared pages minus the globals' pages, as natively), at the earliest after the globals or after the sanitizer's regions; the other words are 0. `auto` creates the arena and, if that fails, the array instead. The map's view of the globals (`bpf_map__initial_value()`, skeleton globals) is the mapping at offset 4096; after the load the map reports `BPF_MAP_TYPE_ARRAY`.
3. **Sanitizer regions** (`LIBBPF_EPASS_ASAN=1`): shadow (one byte per 8 arena bytes, covering arena offsets `[0, lim)`), one header page (`u64 count, first_kind, first_pc, first_addr`, then the sanitizer's per-CPU cursors), quarantine (`ncpu * q * 8` bytes, rounded up to pages). On a native arena they follow the declared arena, which grows by them (`max_entries` increases, `lim` = the enlarged arena); the loader writes them through its mapping, so those pages are allocated and the kernel's page allocator never returns them. Under lowering they follow the globals and the bump allocator starts after them (`lim = size`). Initial shadow: `0xF1` (never allocated) everywhere, including page 0, `0x00` for the globals, `0xF8` for shadow, header and quarantine.
4. **Load.** A program uses the arena if its instructions reference the arena map or call an arena kfunc. Such a program gets the generated options after the loader's popt (`LIBBPF_EPASS_POPT[_<program>]`), and ePass runs on it in user space even without `LIBBPF_ENABLE_EPASS=1` (and with `LIBBPF_EPASS_KERNEL=1`: `arena_lower` is loader-only). If ePass does not apply them (it fails open), the load fails instead of loading the original program, and `LIBBPF_ENABLE_AUTORELOAD` does not apply. A pass that the popt already names is not added. The options are printed at debug level (`prog '<name>': ePass arena popt: ...`):

   ```
   heap_asan(sh=<shadow>,hdr=<header>,ulo=<(u32)user_vm_start>,lim=<bytes>,uhi=<user_vm_start >> 32>,
             palloc=<alloc kfunc id>,pfree=<free kfunc id>,glob=<end offset of the globals: 4096 + their size>,
             alloc=@<insn>:<arg>,free=@<insn>:<arg>,skip=@<insn>,@<insn>...,rz=..,q=..,ncpu=..,mode=..,elide=..,fd=<map fd>)
   arena_lower(fd=<map fd>,size=<size>,pad=4096,hdr=<size+4096>,alloc=<alloc kfunc id>,free=<free kfunc id>)
   ```

   Offsets are arena offsets; under lowering `ulo` and `uhi` are 0. `@<insn>` is where the function starts in the program given to ePass (the entry function at 0, each subprogram where libbpf appended it). `skip` holds the `LIBBPF_EPASS_ASAN_SKIP` functions, the alloc and free functions, and every function they call or pass as a callback, transitively. A named function that is not part of a program is left out of that program's options (debug message); a name that two functions share is ignored with a warning.

**Reading the results.** After `bpf_object__load()`, `bpf_map__epass_arena_info(map, &info)` fills a `struct bpf_epass_arena_info`: the mode (`BPF_EPASS_ARENA_NATIVE` or `_LOWERED`), `base` (the user address of arena offset 0), `size`, the declared size, the allocator header words (lowered), the sanitizer's offsets and a pointer to its record `{count, first_kind, first_pc, first_addr}`. `bpf_map__epass_arena_ptr(map, v)` turns a pointer the program stored in the arena or in a global into a user address, `bpf_map__epass_arena_val(map, p)` the other way round.

**Limitations:**

- Lowered, the pointers a program stores are 32-bit offsets from arena offset 0, not user addresses: user space must translate them (`bpf_map__epass_arena_ptr()`); code that dereferences them directly (the selftests' list walks) does not work unchanged.
- With the arena support active, arena pointers are 4096 higher than with stock libbpf (the globals start at offset 4096), and a native arena has one page more than declared.
- `LIBBPF_EPASS_ASAN_ALLOC` and `_FREE` functions must use their size and pointer arguments in the compiled code: clang specialises a `static` function that is always called with the same constant size and drops an argument that a `static` function does not use, and the sanitizer then passes a size the allocator ignores or a stale pointer. Pass the size from a variable, or make the functions global.
- Only `bpf_arena_alloc_pages` and `bpf_arena_free_pages` are lowered; another arena kfunc stays a kfunc call and a kernel without it rejects the program. Fixed-address allocation (`addr != NULL`) fails under lowering.
- A lowered program that frees pages zeroes them with `bpf_probe_read_kernel()`: loading it needs CAP_PERFMON, and lockdown of kernel reads refuses it.
- Lowered, `size` is a power of two at or above the declared arena plus page 0 (and the sanitizer's regions), at most `LIBBPF_EPASS_ARENA_MAX`; the heap has the declared capacity unless that cap cuts it.
- A declared arena larger than `LIBBPF_EPASS_ARENA_MAX` is lowered to that size, with a warning that names the map and both sizes (`bpf_epass_arena_info` has `user_size`, `size` and `capped`): the same program with a smaller arena, in which allocations fail earlier and addresses wrap at the lowered size instead of at 4 GiB. `LIBBPF_EPASS_ARENA_MAX=strict` makes this a load error.
- A native arena that ends at a 4 GiB boundary (`map_extra` placing it there) cannot be enlarged for the sanitizer: the load fails with `-ERANGE`.
- A program that reads fields of `struct bpf_arena` through CO-RE cannot load on a kernel whose BTF has no such type (before 6.9), whatever the loader does.
- The arena map must be created by this object: a pinned or reused arena map (`bpf_map__reuse_fd()`, `LIBBPF_PIN_BY_NAME`), and so an arena shared by several objects, is refused with `-EOPNOTSUPP`. The light skeleton (`bpf_object__gen_loader`) ignores the variables (warning).
- `bpf_map__initial_value()` and `bpf_map__set_initial_value()` before the load see the globals as declared; after a lowered load the map is an array and `bpf_map__initial_value()` returns its whole value. With the sanitizer, `bpf_map__max_entries()` of a native arena includes its regions.
- With `auto`, the kfunc ids are chosen at relocation, before the arena is created: on a kernel that has arena maps but not the two kfuncs, the native program carries the sentinel ids and is rejected.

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
- `--timing` adds a `TIMING` line with the cost of every load of the run
  ([Timing](#timing)).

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
- `--timing` adds a `TIMING` line after `SUMMARY` with the cost of every load of
  the search ([Timing](#timing)).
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

## Timing

What a load costs, per program, in one machine-readable line. Nothing is printed unless asked for, and the default output of every tool is unchanged.

**Loader hook.** `LIBBPF_EPASS_TIMING=1` makes `bpf_object_load_prog` print on stderr, once per program, when it returns:

```
epass-timing: obj=O prog=P epass=1 compile_us=562 insns_in=60 insns_out=59 loads=1 ok=1 err=0 final=e load_us=56 verified_insns=65 verifier_us=37 total_us=639 att=e:56:0:37:65
```

| Field | Meaning |
|---|---|
| `obj`, `prog` | object file name and program name |
| `epass` | `0` hook off, `1` user-space hook, `k` in-kernel ePass (the compile is inside the syscall) |
| `compile_us` | wall clock of the ePass compile; `-1` when ePass did not run in this process |
| `insns_in`, `insns_out` | instructions given to ePass and returned by it (equal when it is off or failed open) |
| `loads` | number of `BPF_PROG_LOAD` calls for the program, whatever caused them: dropped verifier hints, the original reloaded after a rejection (`LIBBPF_ENABLE_AUTORELOAD=1`), a log requested after a failure, a larger log buffer |
| `ok`, `err` | whether the program loaded, and the errno if not |
| `final` | the form that loaded: `e` ePass's output, `o` the original, `k` in-kernel ePass, `-` none |
| `load_us` | sum of the wall clock around each `BPF_PROG_LOAD` call |
| `verified_insns` | `bpf_prog_info.verified_insns` of the loaded program, `-1` if none |
| `verifier_us` | sum of the kernel's `verification time` over the attempts, `-1` if none reported it |
| `total_us` | wall clock from entering the function to leaving it: compile, every load, hint and log handling, and the query of `verified_insns` (one more syscall, a few microseconds) |
| `att` | one `KIND:WALL_US:ERR:VERIFIER_US:PROCESSED` per attempt, comma separated, in order; `KIND` as `final`; the first 16 are listed |

The verification time and the processed-instruction count come from the verifier's statistics lines, so with this variable set the loads request log level bit 4 (statistics only; a program that has no log gets a private 8 KiB buffer). That is the only change to the loads.

**Drivers.** `epass-load --timing` and `epass-tune --timing` print one `TIMING` line of tab-separated `key=value` fields: `obj`, `prog`, `status` (`LOADED` or `REJECTED`), `rounds` (the loads the repair loop counted, `-` for the search), `loads` (every `BPF_PROG_LOAD` call of the process, including the loop's extra loads for a log of level 2 and the retries after `ENOSPC`), `compile_us` (time in every ePass compile call of the run: the default pipeline's compile before round 0 and compiles whose output was discarded included, the candidate listing of the search not), `load_us` and `verifier_us` (sums over the loads), `total_us` (wall clock of the whole loop or search, not counting the opening of the object), `processed` (the kernel's count for the last accepted load), `orig_insns`, `out_insns` and `attempts` (`WALL_US:LEVEL:ERRNO:VERIFIER_US:PROCESSED` per load). `epass-load` prints it before the round lines, `epass-tune` right after `SUMMARY`; `epass-load --raw --timing` is the same loader with ePass off. `epass-load` accepts the original at round 0 when the kernel does, so for such a program `total_us` is one load plus the unused compile of the default pipeline.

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
| `epass-repair/tests/timing.rs` | the statistics lines of a verifier log (long logs, none, a cut inside a character), the load records, and the `TIMING` line of the drivers |
| `epass-repair/tests/hints.rs` | the `.epass.hints` format (round trip, layout, malformed input), the ELF writer (libbpf opens the result), function names through `.BTF.ext`, record placement under different subprogram layouts, candidates of a program code generation refuses |
| `third-party/ePass-libbpf/tests/epass-hints/run.sh` | libbpf's side without a kernel (light-skeleton load): every record of every called function placed on its instruction in three programs with different layouts, the `llvm-objcopy` route, malformed and switched-off sections, `bpf_program__set_insns` |
