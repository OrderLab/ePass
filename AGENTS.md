# ePass development

Read `README.md` and `docs/DEV_ENVIRONMENT.md` before changing build or kernel
integration code. Check the current Git branch: the implementations differ.

- `dev`: v1, userspace Rust in `core-rs/epass-ir`; historical C in
  `deprecated/core/`.
- `refactor/kernel`: v2, shared `no_std` Rust in `core-rs/epass-core`, userspace
  host in `epass-std`, C ABI in `epass-capi`, and integration scripts in `kernel/`.
- `OrderLab/ePass-kernel`, branch `refactor/kernel`: Linux with the Rust ePass
  object and C glue in `kernel/bpf/epass.c`.

Use this checkout on `refactor/kernel`; do not create additional worktrees.
The kernel checkout is `../ePass-kernel`. Preserve the user's changes and use
explicit working directories when operating on these repositories.

Edit compiler sources in v2 `core-rs/epass-core`, then use its
`kernel/sync-core.sh <kernel-tree>` when updating the generated kernel copy.
Do not edit generated `kernel/bpf/epass/*.rs` directly. The deprecated C
`gen_kernel.sh` is unrelated to the v2 integration and overwrites kernel files.

For v2 compiler changes, build the release workspace and run
`core-rs/scripts/check.sh`. For kernel changes, use
`scripts/dev/epass-dev configure`, `build`, `tests`, and `smoke` from this
checkout. Check that final `.config` retains `RUST=y`, `BPF_EPASS=y`, and BTF.
Artifacts live outside the repositories in `~/.local/share/epass-dev`.

Run BPF load tests and policy changes in the QEMU guests. Kernel installation
on the host is unnecessary. Preserve guest disks and SSH keys between sessions;
use the disposable `smoke` guest for quick checks. When delegating work, assign
distinct files to each agent and report which checkout was changed.
