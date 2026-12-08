# ePass in the kernel (Linux 6.12.120)

**This is the in-kernel integration. It is not the default.** The default kernel is still
unmodified Linux 6.12.120, the submodule `third-party/ePass-kernel` (branch `linux-6.12` of
[OrderLab/ePass-kernel](https://github.com/OrderLab/ePass-kernel)), and ePass runs in user space
there: the hook in `third-party/ePass-libbpf` (`LIBBPF_ENABLE_EPASS=1`) and the static library
`libepass` ([`docs/DEV_ENVIRONMENT.md`](../docs/DEV_ENVIRONMENT.md)). The integration described
below is the branch **`linux-6.12-epass`** of OrderLab/ePass-kernel: the same kernel version, plus
ePass inside `BPF_PROG_LOAD`. Select it with `EPASS_KERNEL_TREE`. It supersedes the earlier Linux
7.2.8 integration (ePass-kernel `refactor/kernel`). `sync-core.sh` and `tests/` in this directory
belong to it; `userspace/` is the test build for the default kernel.

With this integration the kernel runs ePass inside `BPF_PROG_LOAD`, before the verifier.

- **Input.** Loaders submit bytecode, with global and pass options. The kernel takes bytecode
  only: the ePass IR is a user-space format (`epasstool`, `libepass`).
- **Policy.** An administrator policy decides what runs.
- **Implementation.** The compiler is the same `core-rs/epass-core` source as in user space, built
  into the kernel as a Rust object. The kernel side (`kernel/bpf/epass.c`) is plain C on top of the
  C ABI in `epass-core/include/epass.h`.

Check the branch out separately (the submodule is on `linux-6.12`) and point `EPASS_KERNEL_TREE`,
or the arguments of `sync-core.sh` and `tests/build.sh`, at it. `scripts/dev/epass-dev` treats any
tree that has `kernel/bpf/epass/epass_core.rs` as an in-kernel tree. Its commits are:

| Commit | Contents |
|---|---|
| `Linux 6.12.120 (vanilla)` | the kernel.org 6.12.120 release (the branch `linux-6.12`) |
| `bpf: uapi: ePass fields for BPF_PROG_LOAD` | `BPF_F_EPASS`, `epass_gopt`/`epass_popt` and their lengths (kernel and `tools/` copies) |
| `bpf: run ePass in BPF_PROG_LOAD` | the `bpf_prog_load()` hook, the attribute checks, `func_info`/`line_info` hooks in the verifier, the verifier log, `bpf_epass_func_proto()`, `kernel/bpf/epass.c` (host, facts, policy sysctl, load glue), `include/linux/bpf_epass.h`, Kconfig/Makefile, `kernel/configs/epass.config` |
| `bpf: epass: sync core from ePass <rev>` | generated: the compiler crate `kernel/bpf/epass/epass_core.rs` and its modules, and `epass.h` |

Edit the kernel side directly in that checkout and commit there. The compiler itself is never
edited in the kernel tree: change `core-rs/epass-core`, then sync it, as a commit of its own.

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

ePass loaders (ePass-libbpf, and bpftool on it) put the ePass fields after the `BPF_PROG_LOAD`
fields of later kernels, so one loader works on every kernel; the offsets are asserted at compile
time on both sides. A load that sets one of the fields 6.12 does not implement is rejected as by
unmodified 6.12.120: `fd_array_cnt` with `-EINVAL`, `signature`, `signature_size` and `keyring_id`
with `-E2BIG` (they lie past the end of 6.12's `union bpf_attr`). Every other command, and
`BPF_PROG_LOAD` without `CONFIG_BPF_EPASS`, keeps 6.12's attribute size (152 bytes).

**Policy:** `/proc/sys/kernel/bpf_epass_policy`. Writing it requires CAP_SYS_ADMIN, and an invalid
policy is refused. The default is `mode=optin`. The kernel takes no IR, so its policy has no IR
switch: a policy that names `ir` is refused with `-EINVAL`. Examples:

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
  the verifier: the original program is loaded, so it reports them as without ePass. The ePass log
  is appended to the verifier log.
- On a fail-open error (optional passes only), the original program is loaded, and the log says why.
- Forced passes, option errors and policy conflicts reject the load. Rejections before the verifier
  still copy the ePass log into `log_buf`.
- Programs with CO-RE relocations in the load attributes (`core_relo_cnt`, light skeletons: normal
  libbpf applies CO-RE in user space) keep their original instructions: the verifier applies the
  relocations to the original instructions. So do programs longer than the kernel preset's 65,536
  instructions. With a forced pass both are rejected.
- Helper facts come from the verifier's own prototypes (the program type's verifier ops; a
  struct_ops program's own, an freplace program's target's): an argument the verifier does not check
  (`ARG_DONTCARE`) but the built-in table lists stays optional, e.g. `bpf_trace_printk`'s format
  arguments. kfunc facts come from vmlinux BTF; a module kfunc is unknown (the program then loads
  unchanged).
- **Resources.** Memory comes from `kvmalloc`, accounted to the loader's memcg. `cond_resched()`
  runs every 1024 work units, and a pending fatal signal aborts with `-EINTR`. The kernel preset
  limits a compilation to 65,536 input instructions, 64 MB of compiler heap, 10 s and a 64 KB log.
  The deepest kernel stack use measured for a compilation is about 9.8 KB of the 16 KB stack.
  `epass_selftest interrupt` kills loaders in the middle of a long compilation.
- **No panics in the Rust object.** It is built with `-Coverflow-checks=off`. Every index is
  checked, and errors are values.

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
- **The attribute layout:** raw attributes and libbpf's `bpf_prog_load()` reach the same fields;
  the fields of later kernels are rejected as by 6.12.120 (`epass_selftest foreign` prints the
  errnos, also on a kernel without ePass).
- **No IR:** a load without instructions fails as without ePass, the earlier IR layout is rejected,
  and a policy that names `ir` is refused.
- **The verifier log** carries the ePass log; malformed `line_info` gets the verifier's verdict and
  message as without ePass.
- **Failures:** option errors reject; an unknown helper in code that never runs fails open (the
  original loads, the log says why).
- **Every policy form:** off, always, forced, denied, `user_popt=0`, and invalid policy strings.
- **An unprivileged loader** gets ePass with global options, and `-EPERM` for pass options.

`epass_selftest interrupt` (not part of the default run, it depends on timing) loads a
65,000-instruction program that takes much longer to compile than to verify, kills loaders in
the middle of such loads and checks that each dies well within the time of one compilation.
