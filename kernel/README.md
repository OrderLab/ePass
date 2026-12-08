# ePass in the kernel (Linux 6.12.120)

**This is the in-kernel integration. It is not the default.** The default kernel is still
unmodified Linux 6.12.120, the submodule `third-party/ePass-kernel` (commit `836136f` of
[OrderLab/ePass-kernel](https://github.com/OrderLab/ePass-kernel)), and ePass runs in user space
there: the hook in `third-party/ePass-libbpf` (`LIBBPF_ENABLE_EPASS=1`) and the static library
`libepass` ([`docs/DEV_ENVIRONMENT.md`](../docs/DEV_ENVIRONMENT.md)). The integration described
below is the branch **`linux-6.12-epass`** of OrderLab/ePass-kernel: the same kernel version, plus
ePass inside `BPF_PROG_LOAD`. Select it with `EPASS_KERNEL_TREE`. It supersedes the earlier Linux
7.2.8 integration (ePass-kernel tag `linux-7.2.8-epass`). `sync-core.sh` and `tests/` in this directory
belong to it; `userspace/` is the test build for the default kernel.

With this integration the kernel runs ePass inside `BPF_PROG_LOAD`, before the verifier. The
same branch also carries **verifier hints** (`CONFIG_BPF_HINTS`, see "Verifier hints" below):
advice records a loader may attach to `BPF_PROG_LOAD`, which the verifier checks before it uses
them. They are a research prototype with stated soundness conditions. `epass-tune --records` finds
invariant records for a program and stores them in its object; ePass-libbpf sends them.

- **Input.** Loaders submit bytecode, with global and pass options. The kernel takes bytecode
  only: the ePass IR is a user-space format (`epasstool`, `libepass`).
- **Policy.** An administrator policy decides what runs.
- **Implementation.** The compiler is the same `core-rs/epass-core` source as in user space, built
  into the kernel as a Rust object. The kernel side (`kernel/bpf/epass.c`) is plain C on top of the
  C ABI in `epass-core/include/epass.h`.

Check the branch out separately (the submodule stays at the branch's first commit, the unmodified
kernel) and point `EPASS_KERNEL_TREE`,
or the arguments of `sync-core.sh` and `tests/build.sh`, at it. `scripts/dev/epass-dev` treats any
tree that has `kernel/bpf/epass/epass_core.rs` as an in-kernel tree. Its commits are:

| Commit | Contents |
|---|---|
| `Linux 6.12.120 (vanilla)` | the kernel.org 6.12.120 release (`836136f`, the commit the submodule is pinned to) |
| `bpf: uapi: ePass fields for BPF_PROG_LOAD` | `BPF_F_EPASS`, `epass_gopt`/`epass_popt` and their lengths (kernel and `tools/` copies) |
| `bpf: run ePass in BPF_PROG_LOAD` | the `bpf_prog_load()` hook, the attribute checks, `func_info`/`line_info` hooks in the verifier, the verifier log, `bpf_epass_func_proto()`, `kernel/bpf/epass.c` (host, facts, policy sysctl, load glue), `include/linux/bpf_epass.h`, Kconfig/Makefile, `kernel/configs/epass.config` |
| `bpf: epass: sync core from ePass <rev>` | generated: the compiler crate `kernel/bpf/epass/epass_core.rs` and its modules, and `epass.h` |
| `bpf: uapi: verifier hint records for BPF_PROG_LOAD` | `hint_info`, `hint_info_cnt`, `hint_info_rec_size` and `struct bpf_hint_info` (kernel and `tools/` copies), the offset asserts |
| `bpf: verifier hints in BPF_PROG_LOAD (CONFIG_BPF_HINTS)` | the hint code in `verifier.c`, the attribute size and checks in `syscall.c`, Kconfig, `epass.config` |
| `bpf: epass: verifier hints of a program ePass rewrites` | what happens to the records when ePass runs (`kernel/bpf/epass.c`, `bpf_epass_hint_info()`) |
| `bpf: epass: fail closed under a forced pass` | with a forced pass, malformed `func_info`/`line_info` and a fail-open result reject the load |
| `bpf: epass: reserve the compiler's memory before the compile` | the reservation and its allocation callbacks in `kernel/bpf/epass.c` ("Resources" below) |
| `bpf: epass: sync core from ePass <rev>` | generated again from the current core, as after every change of `core-rs/epass-core` |

The generated core is always a commit of its own (the third, and the latest). Edit the kernel side directly
in that checkout and commit there. The compiler itself is never edited in the kernel tree: change
`core-rs/epass-core`, then sync it, as a commit of its own.

```bash
K=/path/to/ePass-kernel                   # a checkout of linux-6.12-epass
kernel/sync-core.sh "$K"                  # core-rs/epass-core -> $K/kernel/bpf/epass/
git -C "$K" add -A kernel/bpf/epass
git -C "$K" commit -m "bpf: epass: sync core from ePass $(git log -1 --format=%h -- core-rs/epass-core)"
```

The sync makes these changes to the core:
- `lib.rs` becomes the crate root `epass_core.rs`, with the kernel lint allowances and the source revision;
- `epass.h` is copied alongside;
- the user-space-only text parser is dropped.

## Interface

**uapi** (`union bpf_attr`, `BPF_PROG_LOAD`):

| Field | Offset | Meaning |
|---|---|---|
| `prog_flags & BPF_F_EPASS` | | request ePass (needed under `mode=optin` unless options are given) |
| `epass_reserved[5]` | 148 | the fields of later kernels this kernel does not implement (`fd_array_cnt`, `signature`, `signature_size`, `keyring_id`); must be zero |
| `epass_gopt`, `epass_gopt_len` | 168, 184 | global options, e.g. `verbose=2,isa=v4` (no NUL needed) |
| `epass_popt`, `epass_popt_len` | 176, 188 | pass options, e.g. `!zext_elim`. Requires CAP_BPF |
| `hint_info`, `hint_info_cnt`, `hint_info_rec_size` | 192, 200, 204 | verifier hints (`CONFIG_BPF_HINTS`): `hint_info_cnt` records of `hint_info_rec_size` bytes (`struct bpf_hint_info`). Requires CAP_BPF |

ePass loaders (ePass-libbpf, and bpftool on it) put the ePass fields after the `BPF_PROG_LOAD`
fields of later kernels, so one loader works on every kernel, and the hint fields after the ePass
fields; ePass-libbpf's `bpf_prog_load()` sends all 208 bytes and takes the hint fields from
`bpf_prog_load_opts` (`hint_info`, `hint_info_cnt`, `hint_info_rec_size`). The offsets are asserted
at compile time on both sides. A load that sets one of the fields 6.12 does not implement is
rejected as by unmodified 6.12.120: `fd_array_cnt` with `-EINVAL`, `signature`, `signature_size`
and `keyring_id` with `-E2BIG` (they lie past the end of 6.12's `union bpf_attr`). `BPF_PROG_LOAD`
takes 208 bytes with `CONFIG_BPF_HINTS`, 192 with only `CONFIG_BPF_EPASS`, 152 with neither; a
field past that size is rejected with `-E2BIG`, as by 6.12.120. With `CONFIG_BPF_HINTS` but not
`CONFIG_BPF_EPASS`, the ePass fields are rejected with `-E2BIG` and `BPF_F_EPASS` with `-EINVAL`, as
by 6.12.120. Every other command keeps 6.12's attribute size (152 bytes).

**Policy:** `/proc/sys/kernel/bpf_epass_policy`. Writing it requires CAP_SYS_ADMIN, and an invalid
policy is refused. The default is `mode=optin`. The kernel takes no IR, so its policy has no IR
switch: a policy that names `ir` is refused with `-EINVAL`. The loader-only pass `arena_lower` (it needs
the loader to replace the arena map) never runs in the kernel: a load that asks for it fails with `-EPERM`, and a
policy that forces or configures it is refused with `-EINVAL`. Examples:

```bash
echo 'mode=optin' > /proc/sys/kernel/bpf_epass_policy        # only requested programs
echo 'mode=always,-zext_elim' > /proc/sys/kernel/bpf_epass_policy
echo 'mode=optin,+const_prop,user_popt=0' > /proc/sys/kernel/bpf_epass_policy
```

The syntax and the precedence table are in [docs/v2/USAGE.md](../docs/v2/USAGE.md#administrator-policy).

**Behavior:**

- ePass runs after the program type is known, and before the LSM hook and the verifier. Both see
  the rewritten program.
- Programs with subprograms (bpf-to-bpf calls, callbacks, exception callbacks) are compiled one
  function at a time; the function starts that only `func_info` knows are passed to the compiler.
- If ePass rewrites the program, `func_info` and `line_info` are remapped to the new instructions
  (sorted, one record per offset; the records of a function ePass left out are dropped), and every
  reader of those records in the verifier reads the remapped copy. Malformed records are left to
  the verifier: without a forced pass the original program is loaded, so it reports them as without
  ePass; with a forced pass the load is rejected (below). The ePass log is appended to the verifier
  log.
- On a fail-open error (optional passes only), the original program is loaded, and the log says why.
- Forced passes, option errors and policy conflicts reject the load. Rejections before the verifier
  still copy the ePass log into `log_buf`.
- **A forced pass fails closed.** With a forced pass in the policy, a load carries ePass's output or
  fails; nothing loads the original program instead. Rejected: programs with CO-RE relocations in
  the attributes or longer than the kernel preset, output the verifier cannot take, a failure of
  the kernel to take ePass's output, hint records ePass cannot use (with the verifier's errno), and
  malformed `func_info` or `line_info`, with the verifier's errno: `-E2BIG` for a nonzero byte past
  the kernel's record (the kernel's record size is written back to `func_info_rec_size` or
  `line_info_rec_size`, as the verifier does, so that a loader can retry with smaller records),
  `-EINVAL` otherwise. The verifier reads those records again, so a loader that changed them after
  ePass looked at them could otherwise get its program past the forced passes. `mode=off` runs no
  pass at all, forced or not.
- Programs with CO-RE relocations in the load attributes (`core_relo_cnt`, light skeletons: normal
  libbpf applies CO-RE in user space) keep their original instructions: the verifier applies the
  relocations to the original instructions. So do programs longer than the kernel preset's 65,536
  instructions. With a forced pass both are rejected.
- Helper facts come from the verifier's own prototypes (the program type's verifier ops; a
  struct_ops program's own, an freplace program's target's): an argument the verifier does not check
  (`ARG_DONTCARE`) but the built-in table lists stays optional, e.g. `bpf_trace_printk`'s format
  arguments. kfunc facts come from vmlinux BTF; a module kfunc is unknown (the program then loads
  unchanged).
- **Resources.** The compiler never calls the page allocator. Before a compilation the glue
  reserves its memory with `kvmalloc` (accounted to the loader's memcg) at its own, shallow, stack
  depth, and the allocation callbacks hand it out (power-of-two blocks, reused per size); direct
  reclaim, its shrinkers and writeback therefore never run on top of the compiler's frames. The
  pool checks every block it takes back or hands out again against its own bounds: a bad free by
  the compiler is dropped, a corrupted free list fails the compile (with a warning), and nothing
  outside the pool is ever handed out or written. A
  compilation that runs out of the reservation (4 MB plus 16 KB per instruction) runs again with
  four times as much, up to 128 MB (a compilation is deterministic). Out of memory, a load keeps
  the outcome it had before: no first reservation fails the load with `-ENOMEM`; a compilation that
  still runs out loads the original program (rejects it with `-ENOMEM` under a forced pass). In a
  memory cgroup at its limit the cgroup's OOM killer can end the loader first, as before (now from
  the reservation, not from inside the compiler).
  `cond_resched()` runs every 1024 work units, and a pending fatal signal aborts with `-EINTR`. The
  kernel preset limits a compilation to 65,536 input instructions, 64 MB of compiler heap, 10 s (over
  all attempts) and a 64 KB log. `epass_selftest interrupt` kills loaders in the middle of a long
  compilation.
- **Kernel stack.** The core's stack below `epass_compile` has a static bound that
  `core-rs/scripts/check.sh` enforces on the core built as the kernel builds it
  (`core-rs/scripts/stack-bound.py`: frames from the object, calls through pointers resolved from
  its LLVM IR, recursion only with a bounded depth); `kernel/stack-bound.sh <build dir>` checks the
  object of a kernel build, with the kernel's own `core`. See `docs/v2/ACCEPTANCE.md` for the
  measured use, also under memory pressure.
- **No panics in the Rust object.** It is built with `-Coverflow-checks=off`. Every index is
  checked, and errors are values.

## Verifier hints

`CONFIG_BPF_HINTS` (enabled by `kernel/configs/epass.config`; it does not need ePass or Rust) lets
`BPF_PROG_LOAD` carry `struct bpf_hint_info` records: checked advice for the verifier, a research
prototype with stated soundness conditions. Two kinds:

- **Invariant** (`BPF_HINT_GENERALIZE`): at instruction `insn_off`, a register or an 8-byte spilled
  scalar of the current frame lies in a range. The verifier applies it only if its own value is
  already inside the range, and then replaces the value by the whole range (so states that differ
  only there are pruned); otherwise it ignores the record. The state can only become more abstract.
- **Contract** (`BPF_HINT_CONTRACT_PRE`, `BPF_HINT_CONTRACT_POST`): a range for an argument or the
  return value of a global function (`insn_off` is its first instruction). The verifier checks it
  at every call and every exit, a violation rejects the program, and it is assumed only where it
  was checked. A function with a return contract cannot be replaced (freplace), and no tail call
  may be reached below it.

A wrong hint can make a load fail or take longer, but cannot make the verifier accept a program it
would otherwise reject as unsafe; the record format and checks are in
`include/uapi/linux/bpf.h` and the comment above `check_hint_info()` in `kernel/bpf/verifier.c`.
Malformed records reject the load (`-EINVAL` and a message), more than 65,536 records with
`-E2BIG`, a loader without CAP_BPF with `-EPERM`; log level 4 counts the records applied and
ignored. Known limits: the checks were tested with negative, mutation and fuzz tests that found
and closed four unsound acceptances during development (`eval/hints/results/soundness.md`), and
nothing guarantees that none is left. With CAP_BPF but neither CAP_PERFMON nor CAP_SYS_ADMIN (the
verifier then checks speculation) the negative, contract, holes and core fuzz sets accept no
unsafe program; that the speculation masks stay correct under hints is argued (a hinted range
still covers the value), not tested at run time.
`epass-tune --records` searches for invariant records on the unmodified program with this kernel's
verifier as the oracle and writes them into the object's `.epass.hints` section; ePass-libbpf places
them in the program it loads and sends them, and loads once more without them if that load fails
(`docs/v2/USAGE.md`, `eval/hints-real/`). Contracts are written by hand (`eval/hints/harness/hload.c`).

**Hints and ePass.** The records describe the program as loaded. When ePass rewrites the program in
the kernel:

- `GENERALIZE` records are dropped (ePass reallocates registers and stack slots). Dropping never
  fails a load by itself, and the ePass log says how many were dropped; but a program that needed
  its records to stay within the verifier's limits is verified without them.
- Contracts are kept, moved through ePass's offset map to the new start of their function (as the
  function's `func_info` record), and dropped with a function ePass leaves out. The verifier checks
  them at every call and exit as before.
- When ePass keeps the original program (not requested, policy, fallback), the records apply
  unchanged.

ePass copies the records once, before it compiles, and checks the copy on the original program as
the verifier will; the verifier then reads that copy instead of the loader's records and checks it
again against the program it verifies. Records the verifier rejects keep the original program, so
they are rejected exactly as without ePass; so do records that cannot be copied as given. Under a
policy with forced passes such records reject the load before the verifier, with the verifier's
errno, so that a loader cannot get past the forced passes with them. This cannot make the
verifier accept an unsafe program: a dropped record takes its checks with it, a moved contract
names a function start that the verifier checks it at, and every record is still checked before it
is used.

## Build, boot and test

```bash
export EPASS_KERNEL_TREE=/path/to/ePass-kernel      # a checkout of linux-6.12-epass
scripts/dev/epass-dev doctor        # also checks make rustavailable
scripts/dev/epass-dev configure     # epass.config + qemu.config + bpf.config + epass-kernel.config
scripts/dev/epass-dev build
scripts/dev/epass-dev tests         # kernel/tests/build.sh
scripts/dev/epass-dev smoke         # the selftest in a disposable initramfs
scripts/dev/epass-dev image && scripts/dev/epass-dev vm
scripts/dev/epass-dev ssh 'sudo /artifacts/epass_selftest /artifacts'
```

Without the wrapper: `kernel/tests/build.sh <out dir> <kernel tree>` builds the tools against the
uapi headers of that tree, and `epass_selftest <dir with p1.blob>` runs as root in a guest.

`epass.config` disables `MODVERSIONS`, because Rust requires `GENDWARFKSYMS` with it. Rust has other
dependencies too, e.g. no `RANDSTRUCT`. If `CONFIG_RUST` drops out, `BPF_EPASS` silently goes with
it, so check the result (`epass-dev configure` does).

The selftest checks:

- **Kernel and user space agree.** It compares what the kernel keeps of a program compiled by ePass
  in the kernel (xlated instructions, `func_info`, `line_info`) with the user-space ePass output of
  the same program, compiled with the libbpf hook's facts and remapped as the hook does, loaded
  without ePass. They agree exactly when the two compilers produce byte-identical output.
- **Programs:** straight-line code, a loop, bpf-to-bpf calls with and without BTF, a `bpf_loop`
  callback, a function ePass leaves out (its records are dropped), and a void LSM hook with a `void`
  helper and `void` kfuncs before a shared exit.
- **The attribute layout:** raw attributes and libbpf's `bpf_prog_load()` reach the same fields,
  the hint fields included; the fields of later kernels are rejected as by 6.12.120
  (`epass_selftest foreign` prints the errnos, also on a kernel without ePass).
- **Verifier hints and ePass:** a `GENERALIZE` record of a program ePass rewrites is dropped and
  the program is otherwise unchanged; a `CONTRACT_PRE` and a `CONTRACT_POST` that the program needs
  move with their global function (checked: the function's `func_info` record moved), are applied,
  and a call or an exit that violates them is still rejected; a contract on a function ePass leaves
  out is dropped with it; malformed records (a contract on a static function, a record inside an
  `ld_imm64`, an offset past the program) get the same errno and message with and without ePass;
  when ePass keeps the original (fail-open) the records apply unchanged; an unprivileged loader
  gets `-EPERM` for hints with and without ePass.
- **No IR:** a load without instructions fails as without ePass, the earlier IR layout is rejected,
  and a policy that names `ir` is refused.
- **The verifier log** carries the ePass log; malformed `line_info` gets the verifier's verdict and
  message as without ePass.
- **Failures:** option errors reject; an unknown helper in code that never runs fails open (the
  original loads, the log says why).
- **A forced pass fails closed:** malformed `func_info` and `line_info` and every kind of unusable
  hint record (a fault, a nonzero byte past the record, a malformed record, no CAP_BPF, too many
  records, a bad record size) get the same errno under a forced policy as from the verifier without
  ePass, and the record size written back for a nonzero tail; a second thread that keeps flipping a
  `func_info` record between malformed and well-formed never gets the original program loaded
  (2,000 loads; `epass_selftest race N` runs N).
- **Every policy form:** off, always, forced, denied, `user_popt=0`, and invalid policy strings.
- **An unprivileged loader** gets ePass with global options, and `-EPERM` for pass options.

`epass_selftest interrupt` (not part of the default run, it depends on timing) loads a
65,000-instruction program that takes much longer to compile than to verify, kills loaders in
the middle of such loads and checks that each dies well within the time of one compilation.
