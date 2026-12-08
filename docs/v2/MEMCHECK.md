# Memory checks: `msan` and `pointer_check`

Two enforcement passes that check memory accesses of a program at run time.
Both are off by default. A loader enables them in popt; an administrator
forces them in the kernel policy (`+msan`, `+pointer_check(...)`). Both stop a
violation with `throw`, which `lower_throw` turns into `return throw_ret`
(gopt `throw_ret`, default 0). In a subprogram, the throw returns `throw_ret`
from that subprogram and the caller continues with that value as the result
of the call.

The bound of every check is a **fixed fact**: the 512-byte frame of a
function activation, the bytes a store wrote, the size argument of a helper
prototype, the `value_size` of a map. No check depends on the verifier's
range inference. A check therefore still holds when that inference is wrong.

| Check | Bound | Source of the bound |
|---|---|---|
| `msan` | the bytes written in this activation | fixed facts: the 512-byte frame, the stores, the helper prototypes' buffer sizes (`helper_args.rs`) |
| `pointer_check(null)` | non-NULL | fixed fact: the helper prototype says the result may be NULL |
| `pointer_check(stack)` | `[lo, -size]` in the frame | fixed fact (the 512-byte frame), narrowed to the lowest address the access can reach by ePass's own provenance analysis (at least the program's frame region) |
| `pointer_check(map)` | `[0, value_size - size]` | fixed fact: the map's `value_size` (option or host facts) |
| `clamp` (for comparison) | the directive's bound | the verifier's own inference (its error message, through the repair driver) |

**Where a check that throws is not placed.** The verifier rejects a program
that exits while it holds a `bpf_spin_lock`, an RCU read lock or a reference.
Neither pass places a throwing check where a `bpf_spin_lock` may be held; the
log counts those cases. `lower_throw` now releases what a function holds at a
throw (ringbuf reservations and dynptrs, open-coded iterators, the spin lock,
RCU and no-preemption sections), so a check inside a `bpf_for` loop or an RCU
section loads, and the spin-lock exclusion is more than the lowering needs
today; it is kept as it was measured. A throwing check where a reference that
ePass cannot release is held (a socket lookup, `bpf_kptr_xchg`, a `KF_ACQUIRE`
kfunc) makes the compile fail (`-EOPNOTSUPP`). The `mask` form of
`pointer_check` does not throw.

## `msan`: no read of an unwritten stack byte

**Property.** Take any activation of any function: the main program, a
bpf-to-bpf callee, or a callback. Each has its own frame. A load from the
function's own frame throws if any byte it reads has not been written
earlier in the same activation. The load may be at `[r10 + c]` or through a
pointer derived from `r10`, at a constant or a variable offset. Granularity
is the byte: an 8-byte load of a slot where only 4 bytes were stored is a
violation.

A byte counts as written in these cases:

| Event | Bytes written |
|---|---|
| a store of the function through a frame pointer | the stored bytes, at a constant or a run-time offset |
| a helper gets `p = r10 + c` as an `ARG_PTR_TO_UNINIT_MEM` buffer (`M` in `helper_args.rs`) | `[p, p + size)` for a constant size argument; from `p` to the frame top otherwise |
| a helper gets `p` as a `long`, `int` or dynptr argument (`L`, `I`, `D`) | 8, 4 or 16 bytes |
| a helper gets `p` as read-only memory, a map key or a map value (`R`, `K`, `V`) | nothing |
| a helper gets `p` as any other argument kind; a kfunc gets `p` | from `p` to the frame top (conservative) |
| a frame pointer goes to code of the program (a local call, a helper that runs a callback, a call that also gets a function reference), to a call with unknown arity, or to an opaque instruction (atomics); a frame pointer of unknown offset goes to a call | the whole frame (conservative) |

The check is on the read, not on the use of the value: a read whose value
the program then ignores (a speculative load, a struct copy that includes
padding) is stopped too. Compilers do emit such reads: clang -O1 hoists a
load of a stack slot above the branch after which the value is dead, and on
the path where the slot was never written the pass stops a program that is
correct. A check at the first use of the value (as MemorySanitizer does) would
not; it is not implemented.

The conservative rows mean the pass never stops a read of bytes that were
written. The cost is a missed report when a callee leaves a byte unwritten.

**What is decided statically.** The pass runs two forward dataflow analyses
over the frame bytes of each function. One finds the bytes written on every
path; the other finds the bytes written on some path. Each constant-offset
read is then handled in one of three ways:

| The bytes read are | What the pass does |
|---|---|
| all written on every path | no check (*discharged*) |
| some byte written on no path | the read always violates the property: it becomes `throw`, and the pass logs a warning |
| otherwise | a run-time check of the bytes not written on every path |

A read through a frame pointer with a variable offset is always checked at
run time.

**The shadow** holds only the bytes that need a run-time check. It uses 1 bit
per stack byte, so one shadow byte covers an 8-byte granule. It lives in one
ePass frame slot, which codegen places below the program's frame, so it
needs no map and works in the kernel host.

- **Size.** The slot spans the lowest to the highest tracked granule, rounded
  up to 8 bytes: 8 bytes of stack per 64 tracked frame bytes, 64 bytes at
  most. A variable-offset read tracks every byte at or above the lowest
  address it can reach.
- **Initialisation.** The slot is zeroed at function entry with one 8-byte
  store per 64 frame bytes.
- **Updates.** A store updates the shadow only for tracked bytes that are not
  already known to be written. A store that leaves a granule fully set is a
  single `*(u8 *)(shadow) = 0xff`; other stores use a load, an `or` and a
  store.
- **Checks.** A check is a shadow byte load, an `and` (unless the read covers
  the whole granule) and a branch to `throw`. The verifier requires stack
  accesses aligned to their size, so one access touches one granule.

The shadow needs room below the program's frame. ePass cannot always bound
the frame addresses a program uses: an offset of unknown sign, or a frame
pointer that escapes, counts as using the whole frame. When the shadow does
not fit, compilation fails with `NoStack`: the loader then loads the original
program, and a forced pass refuses it.

A variable-offset access finds its frame offset at run time as `p - r10`, a
pointer difference. Addresses outside the tracked range are not checked:
such a pointer is not a frame pointer on that path. The verifier accepts the
pointer difference when it accepts reads of uninitialised stack, because both
`allow_ptr_leaks` and `allow_uninit_stack` are `perfmon_capable()`.

**Not covered.**

- Reads through a pointer into another activation's frame. A callee or a
  callback that reads its caller's frame through an argument is not checked.
- Helper reads of the frame, for example a map key with padding or a perf
  event record. These are checked only with `msan(args)`, and only for
  read-only memory arguments with a constant size (`R` + `S`). Map keys and
  values (`K`, `V`) need the map's key and value sizes and are never checked.
- Opaque instructions (atomics) on the stack. They count as writes of the
  whole frame.

**Cooperative and independent checks.**

- **Cooperative** (default). A check loads a shadow byte and branches to its
  own `throw` block. The verifier tracks the shadow's contents on every path,
  because they are constant stores into a stack slot, and removes a check
  that no explored path can fail. Where the verifier's tracking of stack
  writes is wrong, the check is gone.
- **Independent** (`msan(indep=1)`). The loaded shadow byte goes through the
  stack idiom of `forget`: a 4-byte store and load in the upper half of an
  ePass slot. The verifier cannot decide the check, so it always executes.
  The cost is 2 more instructions per check and 8 more bytes of stack.

**Placement.** The pass runs in the canonicalize phase, after `frame_align`
and before `stack_promote`. `stack_promote` forwards stored values to loads
and defines a read that no store reaches as 0, so after it the reads to check
no longer exist. The shadow uses ePass slots, which later passes never
promote or remove. The checks are branches to `throw`, which optimisations
keep.

**Usage.** `msan`, `msan(args)` (also helper reads of constant size),
`msan(indep=1)`, `msan(args;indep=1)`. With `verbose=2` the log reports
the following, per function: the reads checked at run time (their kind, and
how many have a variable offset), the reads
discharged statically, the reads that always see an unwritten byte, the
shadow updates and the shadow size.

## `pointer_check`: NULL and bounds checks with fixed bounds

The checks are selected as `;`-separated items. With no item, all three are
on.

- **`null`.** Some helpers return a pointer that may be NULL, by their
  prototype (`RET_PTR_TO_*_OR_NULL` or `PTR_MAYBE_NULL` in Linux 6.12): map
  lookups, the local storages, `bpf_ringbuf_reserve`, the socket lookups and
  casts, `per_cpu_ptr`, `kptr_xchg`, `dynptr_data`, `sock_from_file`. A host
  signature that returns `MapValueOrNull` or `MemOrNull` counts too. Kfunc
  results are not checked: their BTF does not say `KF_RET_NULL`. The pass
  checks such a pointer for NULL before it is used in pointer arithmetic
  (`add`/`sub`) or as the base of a load or store. The guard is
  `if p == 0 -> throw`. It is discharged statically in two cases:
  - a `p == 0` / `p != 0` branch dominates the use through its non-NULL
    successor, and that successor is entered only from the branch;
  - a check the pass inserted earlier dominates the use.

  The verifier refuses these uses on a `*_or_null` pointer; the check stops
  them where the verifier's type tracking was wrong.
- **`stack`.** A load or store through a frame pointer stays inside the
  frame: `[r10 + d, +size)` with `-512 <= d <= -size`. A constant `d` is
  decided statically; an access outside the frame becomes `throw`. A variable
  `d` is checked at run time against `[lo, -size]`. `lo` is the lowest
  address the access can reach by ePass's provenance analysis
  (`r10 + c + x` with `x >= 0`: `c + off`). It is never below the lowest
  address of the program's frame region, where ePass places its own slots
  below, and it is the whole frame when that is unknown. So an access
  redirected by the mask never lands in ePass's slots. The bound is the frame
  size, narrowed to that range. A frame access whose base is not
  structurally `r10 + scalars + constant` (a phi of frame pointers) is not
  checked; the log counts it.
- **`map`.** A load or store through a map value pointer stays inside the
  value: `[p + d, +size)` with `0 <= d <= value_size - size`. A map value
  pointer is the result of `bpf_map_lookup_elem` or
  `bpf_map_lookup_percpu_elem` on a map named by `ld_imm64`, or an `ld_imm64`
  map value. Constant offsets are decided statically. The bound is the map's
  `value_size`, taken from one of two places:
  - a `map=IMM:SIZE` item, where IMM is the map's `ld_imm64` immediate (fd or
    index);
  - the host's map facts: the `map` callback of `struct epass_facts`, which
    the libbpf hook and `epass-load` provide, for the map types whose lookup
    returns a pointer to the value (hash, array, their per-CPU and LRU
    variants, LPM trie; a sockmap lookup returns a socket, a map-in-map
    lookup a map).

  An access to a map whose value size is unknown is not checked; the log
  counts it.

**Cooperative and independent checks.** A compare-and-branch check is
removed by the privileged verifier when the verifier can decide the
comparison and no other branch reaches the check's target block
(`opt_hard_wire_dead_code_branches`, `opt_remove_dead_code`). Such a check
costs nothing at run time where the verifier can prove it. It also protects
nothing where the verifier's belief is wrong, because the verifier removes it
on the strength of that belief. An arithmetic mask is never removed, and
neither is a check on a value the verifier knows nothing about. Both passes
therefore offer two kinds of check:

| Kind | Option | What it emits | On a violation |
|---|---|---|---|
| cooperative | default (`indep=0`) | `if t > M -> throw` on the variable part `t` of the offset, shifted so that the valid range is `[0, M]`; every check has its own `throw` block, so the verifier can remove the ones it proves; the access keeps its own pointer | `throw` |
| independent | `indep=1` | the same guard on a copy of `t` that the verifier has been made to forget (the stack idiom of `forget` when `t` is provably below 2^32, otherwise the xor idiom with `bpf_get_prandom_u32`). The pointer is rebuilt from the checked copy, so the verifier's acceptance of the access rests on the check. | `throw` |
| independent mask | `form=mask` | `t & ~((t \| (M - t)) s>> 63)`, the kernel's `array_index_nospec` construction: five ALU instructions, no branch | the access goes to the lowest valid offset; nothing is reported |

In the independent forms the pointer is rebuilt as `(base + (lo - off)) + t`,
with `t` finally masked by the next `2^k - 1` and, for the stack, aligned to
the access size; for valid offsets this changes nothing. For a stack access,
`lo` is the lowest address the access can reach by ePass's provenance
analysis (`r10 + c + x` with `x >= 0`), so the verifier does not see a wider
range than the access's own.
A constant added to a pointer stays in its fixed offset, whereas a negative
constant added to the scalar would lose the scalar's unsigned bounds in the
verifier. In a program the verifier accepts, the `mask` is computed as all
ones, so the offset keeps the range the verifier already had.

What the independent stack check costs in acceptance: the verifier knows the
forgotten offset only from the check, so it sees the access reach anywhere in
`[lo, -size]`. When that range covers an iterator or a dynptr slot above the
accessed array, a variable-offset read is refused (`invalid read from
stack`). The extra 8-byte slot of the stack idiom can also push a deep call
chain past 512 bytes. The cooperative form changes neither: the access keeps
its own pointer.

NULL checks are always cooperative. An independent NULL check would need a
copy of the pointer as a scalar that the verifier does not track, with the
dereference depending on the check. Neither is available:

- A privileged program can derive scalars from a pointer. A pointer
  difference such as `p - r10` loses the absolute value, so it cannot test
  for NULL. A copy through `bpf_probe_read_kernel` can, but costs a helper
  call per check.
- The dereference uses the pointer itself, so its acceptance still rests on
  the verifier's own NULL tracking.
- A partial reload of a spilled pointer is refused on 6.12 (`invalid size of
  register fill`).

None of these is implemented.

The log at `verbose=2` names the kind of every check the pass inserted.

**Not covered.**

- Accesses whose base is not structurally `r10 + ...` or
  `map value + ...`: a pointer reloaded from memory, a phi of different
  objects.
- Atomics.
- Helper memory arguments. Their bounds are the helper's own checks.
- Context, packet, ringbuf and BTF pointers.
- Map values of unknown size.

**Usage.** For example: `pointer_check`, `pointer_check(null)`,
`pointer_check(stack;map;map=3:64;indep=1)`, `pointer_check(map;form=mask)`.
With `verbose=2` the log reports the NULL and bounds checks inserted (and
their kind) and discharged, the accesses that are always out of bounds, the
map accesses of unknown size, and the checks not placed under a spin lock.

## `clamp` and the C core's masking passes

The C core's in-kernel masking pass ran after the verifier reported an
out-of-bounds map value access. Its two copies under the names
`masking_dupload` and `masking_puc` are the same code. The pass put
`if index > value_size - size -> return 1` in front of the offending `add`.
That is `clamp(ptr:AT:OPND:MAX)` with `MAX = value_size - size` and gopt
`throw_ret=1`. The bound comes from the verifier's message, through the
repair driver. `epass-std/tests/clamp_masking.rs` shows the equivalence and
the shapes that the C pass skipped.
