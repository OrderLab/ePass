# ePass development

Read `README.md` and `docs/DEV_ENVIRONMENT.md` before changing build or kernel
integration code. Check the current Git branch: the implementations differ.

- `main`: v1, userspace Rust in `core-rs/epass-ir`; historical C in
  `deprecated/core/`.
- `dev`: v2, shared `no_std` Rust in `core-rs/epass-core`, userspace host in
  `epass-std`, C ABI in `epass-capi`, and integration scripts in `kernel/`. CI
  runs on pushes to `dev` and `main`.
- `OrderLab/ePass-kernel` has one branch, `linux-6.12-epass`. Its first
  commit, `836136f` (`Linux 6.12.120 (vanilla)`), is unmodified Linux 6.12.120,
  the default kernel: the submodule `third-party/ePass-kernel` is pinned to
  that commit, not to the head of the branch (do not run
  `git submodule update --remote` on it). ePass runs in user space there: the
  hook in `third-party/ePass-libbpf` (`LIBBPF_ENABLE_EPASS=1`) and the static
  library `libepass` from `core-rs/epass-capi`.
- The head of `linux-6.12-epass`: the same Linux 6.12.120
  with the in-kernel integration (Rust ePass object generated from the current
  core, C glue in `kernel/bpf/epass.c`); select it with `EPASS_KERNEL_TREE`.
  The kernel takes bytecode only; the IR is a user-space format.
  `kernel/sync-core.sh` and `kernel/tests` belong to it. The earlier Linux 7.2.8
  integration (ePass-kernel tag `linux-7.2.8-epass`) is superseded. The branch also
  carries verifier hints (`CONFIG_BPF_HINTS`, `hint_info` in `BPF_PROG_LOAD`):
  checked advice, a research prototype measured in `eval/hints/`; no compiler
  pass produces it yet.

Use this checkout on `dev`; do not create additional worktrees.
The kernel checkout is the submodule `third-party/ePass-kernel`; there is no
sibling `ePass-kernel` checkout. Preserve the user's changes and use
explicit working directories when operating on these repositories.

Use only the Rust toolchain pinned in `rust-toolchain.toml` (1.93.1) for
`core-rs`, CI and, in an in-kernel tree, the kernel; do not add a second
version or an MSRV gate. The default kernel is built without Rust.

Commit submodule changes on that submodule's own branch (table in
`docs/DEV_ENVIRONMENT.md`) and push it before committing the new pointer here.

Edit compiler sources in v2 `core-rs/epass-core`. Only the `linux-6.12-epass`
kernel branch has a generated copy of the core; there, `kernel/sync-core.sh
<kernel-tree>` updates it (commit it on its own) and generated
`kernel/bpf/epass/*.rs` must not be edited directly. The core runs on the
kernel stack there: keep its frames small. The deprecated C `gen_kernel.sh` is unrelated to the v2
integration and overwrites kernel files.

For v2 compiler changes, build the release workspace and run
`core-rs/scripts/check.sh`. To build and boot the kernel and test the
user-space path, use `scripts/dev/epass-dev configure`, `build`, `tests`, and
`smoke` from this checkout. On the default kernel, `tests` builds `libepass`, a
static loader on `third-party/ePass-libbpf` and the `core-rs/bpftests`
programs, and `smoke` loads each program in a disposable guest with ePass off
and on. The script detects an in-kernel tree (it has
`kernel/bpf/epass/epass_core.rs`) and then also merges the tree's
`epass.config` and `scripts/dev/epass-kernel.config`, builds with Rust, and
checks that the final `.config` retains `RUST=y`, `BPF_EPASS=y`, `BPF_HINTS=y`
(when the tree has it), and BTF; for such a tree `tests` builds `kernel/tests`
and `smoke` runs the kernel selftest.
For every tree it checks BTF and the BPF options in `scripts/dev/bpf.config`.
Artifacts live outside the repositories in `~/.local/share/epass-dev`.

Run BPF load tests and policy changes in the QEMU guests. Kernel installation
on the host is unnecessary. Preserve guest disks and SSH keys between sessions;
use the disposable `smoke` guest for quick checks. When delegating work, assign
distinct files to each agent and report which checkout was changed.
