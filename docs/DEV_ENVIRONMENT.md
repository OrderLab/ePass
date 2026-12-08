# Kernel development environment

V2 lives on ePass **`dev`**, where CI runs. ePass-kernel has one branch,
**`linux-6.12-epass`**. The default kernel is its first commit, `836136f`:
unmodified Linux 6.12.120, and ePass runs in user space (the
libbpf hook and `libepass`). The in-kernel integration is the head of
the branch: the same Linux 6.12.120 with ePass inside
`BPF_PROG_LOAD`, synced with the current core, and with verifier hints
(`CONFIG_BPF_HINTS`, a research prototype of checked advice in `BPF_PROG_LOAD`);
it is not the default and is selected with `EPASS_KERNEL_TREE`
([`kernel/README.md`](../kernel/README.md)).
It supersedes the earlier Linux 7.2.8 integration, kept as the ePass-kernel
tag `linux-7.2.8-epass`. The v1 userspace Rust implementation is on ePass `main`.
Use this checkout directly; no additional worktrees are needed:

```text
~/ePass/                            ePass dev (v2); helpers and these notes
~/ePass/third-party/ePass-kernel/   ePass-kernel at 836136f (Linux 6.12.120, unmodified)
~/.local/share/epass-dev/           kernel build, VM disks, SSH key, test tools and logs
```

This checkout's submodules are initialized at their recorded revisions,
including its kernel submodule, which is the kernel tree the helpers use.
`EPASS_KERNEL_TREE` selects another tree, for example a checkout of
`linux-6.12-epass`: the helpers tell the two kinds of tree apart by the file
`kernel/bpf/epass/epass_core.rs` (see "In-kernel ePass" below).

Each submodule is pinned at the head of its own branch, except the kernel,
which is pinned at the first commit of its branch (the unmodified kernel;
`git submodule update --remote` would move it to the in-kernel integration,
so do not use it there). Commit submodule
changes on that branch and push it before committing the new pointer here:

| Submodule | Branch |
|---|---|
| `third-party/ePass-kernel` | `linux-6.12-epass` (pinned at its first commit `836136f`, unmodified Linux 6.12.120; the head is the in-kernel integration) |
| `third-party/ePass-libbpf` | `refactor/kernel` |
| `third-party/ePass-bpftool` | `rs` |
| `third-party/ePass-falcolib` | `master` |
| `third-party/ePass-xdp-tools` | `dev` |

## Rust migration

The default kernel is built without Rust. The in-kernel integration (kernel
branch `linux-6.12-epass`) requires it: `CONFIG_BPF_EPASS` depends on
`BPF_SYSCALL && RUST`. The shared compiler has been migrated in v2:

- `core-rs/epass-core` is `#![no_std]`, dependency-free, uses fallible allocation
  through a host interface, and exports `epass_compile`.
- `epass-std` provides userspace allocation, time and logging; `epass-capi`
  supplies the userspace C library.
- On `linux-6.12-epass`, kernel C glue supplies the kernel host callbacks and
  calls the same Rust core. `kernel/sync-core.sh <kernel-tree>` copies the
  shared source into `kernel/bpf/epass/` (a commit of its own); the text parser
  is omitted from the kernel build. The kernel takes bytecode only.

This migration is absent from v1 (`main`); its `epass-ir` crate uses `std`. Historical
MSan, counter and masking passes are not in the v2 pass registry. bpf-to-bpf
calls and callbacks are compiled in user space and in the kernel; optional
processing can fall back to the original bytecode. See the v2
`kernel/README.md` for policy, CO-RE and resource limits.

The v1 core shifts direct r10-relative loads/stores when adding stack
space, while arithmetic-derived pointers keep their old offsets (D9 in
`docs/design.md`). V2 keeps the original frame fixed and places its own slots
below every original access, including pointers passed to helpers. The
`regression_helper_stack_pointer_with_pass_slot` semantic test checks a
helper-written buffer alongside a pass-owned slot and register spills; when
the original buffer reaches offset -512, compilation returns `NoStack`.

## Toolchains

ePass targets one Rust toolchain, **1.93.1**, pinned in
[`rust-toolchain.toml`](../rust-toolchain.toml) with `rust-src`, rustfmt,
Clippy, rust-analyzer, and `x86_64-unknown-none`. `core-rs` and CI use it, and
so does the kernel build of an in-kernel tree; no other version is tested,
including the kernel's minimum rustc. The default kernel build uses no Rust (it
needs Clang/LLD, pahole for BTF and `bc`); only `libepass` is built by cargo.
Rust 1.93.1 uses LLVM 21.1.8, matching the Clang/LLVM/libclang 21 packages.
Bindgen 0.72.1 supplies the in-kernel tree's generated bindings.

The wrapper sources `~/.cargo/env`, sets `RUSTUP_TOOLCHAIN` to the pinned
channel (Kbuild runs rustc in an in-kernel tree, where rustup would not find
`rust-toolchain.toml`), selects `/usr/lib/llvm-21/bin`, and invokes Kbuild
with `LLVM=1`. Overrides are available through `EPASS_RUST_TOOLCHAIN` and
`EPASS_LLVM_BINDIR`. Kernel output is kept out of the source tree.

For another Ubuntu 26.04 host, install the system dependencies:

```bash
sudo apt-get update
sudo apt-get install -y build-essential bc bison flex clang llvm lld \
  libelf-dev libssl-dev libbpf-dev zlib1g-dev libzstd-dev libcap-dev \
  libncurses-dev pkg-config cmake ninja-build cpio rsync dwarves gdb \
  qemu-system-x86 qemu-utils cloud-image-utils busybox-static python3 shellcheck
# only to build an in-kernel (linux-6.12-epass) tree:
sudo apt-get install -y libclang-dev llvm-21-dev bindgen
```

Install [rustup](https://rustup.rs/) without a default toolchain, then the
pinned one from this checkout:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none
. ~/.cargo/env
cd ~/ePass
rustup toolchain install    # channel, components and targets from rust-toolchain.toml
rustup default 1.93.1       # optional: the same toolchain outside this checkout
```

When the pin changes, run `rustup toolchain install` again.

For an in-kernel tree, these tools follow the [kernel Rust quick start](https://www.kernel.org/doc/html/latest/rust/quick-start.html).
The exact branch requirements are in the kernel's
`scripts/min-tool-version.sh`; `make LLVM=1 rustavailable` checks them.

## Build and run

From `~/ePass`:

```bash
scripts/dev/epass-dev doctor
scripts/dev/epass-dev configure
scripts/dev/epass-dev build
scripts/dev/epass-dev tests
scripts/dev/epass-dev smoke
```

`JOBS` limits the parallel jobs of `build` and `tests` (default: all CPUs).

`configure` merges `x86_64_defconfig`, `scripts/dev/qemu.config` (serial,
virtio, ext4, 9p and BTF; required boot drivers are built in) and
`scripts/dev/bpf.config` (what BPF development and evaluation need from a stock
6.12 kernel: BTF, JIT, cgroup, LSM, tracing and networking program types,
arena, sched_ext and lirc; each option is commented). It disables
`MODVERSIONS`, leaves `uname -r` at the plain `6.12.120`, and checks that BTF,
the boot drivers and every option of `bpf.config` survived Kconfig resolution.
No Rust is involved in the kernel.

`tests` builds, against the kernel just built (it needs `vmlinux` for its BTF),
the user-space test set in `kernel/userspace/`: `libepass.a`, `libbpf` from
`third-party/ePass-libbpf` with `libepass` inside, a static loader
`epass_load`, and the programs of `core-rs/bpftests` as BPF objects with a
`vmlinux.h` of that kernel.

`smoke` boots a disposable BusyBox initramfs under QEMU/KVM and loads every
program with `epass_load`: each one twice, with `LIBBPF_ENABLE_EPASS=0` and
`=1`. It passes when every program the kernel accepts without ePass is also
accepted with ePass and ePass compiled at least one program (a program for
which ePass fell back to the original is not counted as compiled). It prints
the counts and returns failure on a lost program, a panic or a timeout. It
needs no guest disk, network or host root privileges, and loads BPF programs
only inside the guest.

The Ubuntu 24.04 guest provides a persistent development shell:

```bash
scripts/dev/epass-dev image
scripts/dev/epass-dev vm
# In another terminal:
scripts/dev/epass-dev ssh
scripts/dev/epass-dev ssh uname -r        # 6.12.120
scripts/dev/epass-dev ssh 'sudo /artifacts/epass_load /artifacts/objs/*.o'
```

Any loader on `third-party/ePass-libbpf` runs ePass the same way in the guest:
`sudo LIBBPF_ENABLE_EPASS=1 ./my_loader prog.o`.

The base is Canonical's [Ubuntu Noble minimal cloud image](https://cloud-images.ubuntu.com/minimal/releases/noble/release/),
checked against its SHA256 manifest. A separate 40 GiB qcow2 overlay preserves
guest changes. Cloud-init supplies a local SSH key, DHCP, and the shared
directories `/workspace` (v2 checkout) and `/artifacts` (test tools), both read-only.
The default account is `ubuntu`, with sudo access.

Defaults: 8 vCPUs, 8 GiB RAM, SSH at `127.0.0.1:2222`. Set `CPUS`, `MEMORY`,
or `SSH_PORT` to change them. QEMU stays attached to its serial console;
shut down with `sudo poweroff` over SSH or exit with Ctrl-A X.

```bash
DEBUG=1 scripts/dev/epass-dev vm
gdb ~/.local/share/epass-dev/build/kernel/vmlinux-gdb
# In GDB:
target remote 127.0.0.1:1234
```

Debug mode disables address randomization and exposes GDB only on loopback.
`build` refreshes `vmlinux-gdb` with the full debug information, omitting an
optional DWARF index that makes GDB warn with this LLVM version. The original
`vmlinux` is retained. `scripts/dev/epass-dev editors` regenerates
`compile_commands.json` in the kernel build directory (and `rust-project.json`
for an in-kernel tree); point rust-analyzer and your C editor at those files.

The source and disk paths are configurable with `EPASS_SOURCE`,
`EPASS_KERNEL_TREE`, and `EPASS_DEV_DIR`; see `epass-dev --help`. A build
directory made from another kernel version (for example an old Linux 7.2.8
build) is refused: move it away or use another `EPASS_DEV_DIR`.

### In-kernel ePass

A kernel tree that contains `kernel/bpf/epass/epass_core.rs` (the
`linux-6.12-epass` branch of ePass-kernel, Linux 6.12.120) is built with ePass:
select it with `EPASS_KERNEL_TREE`. `configure` merges the kernel's
`epass.config`, `qemu.config`, `scripts/dev/bpf.config` (the same BPF features as
a stock tree) and `scripts/dev/epass-kernel.config` (Rust, `BPF_EPASS`,
`BPF_HINTS`, the `-epass` suffix), needs Rust and bindgen, and checks that
`RUST=y`, `BPF_EPASS=y`, `BPF_HINTS=y` (in a tree that has it), BTF and the
options of `bpf.config` stayed enabled; `doctor` also runs `make rustavailable`.
`tests` builds `epass_selftest` and the other tools of `kernel/tests/build.sh`,
and `smoke` runs the kernel selftest in the initramfs: it compares kernel and
user-space output (programs with subprograms and callbacks included) and
exercises the attribute layout, the refusal of IR, verifier logs, errors,
administrator policies, an unprivileged loader, and verifier hints on programs
ePass rewrites or keeps. In the cloud guest, use
`scripts/dev/epass-dev ssh 'sudo /artifacts/epass_selftest /artifacts'`.

For the complete v2 compiler gates:

```bash
cd ~/ePass/core-rs
cargo build --release --workspace --locked
./scripts/check.sh
```

Agent onboarding and checkout rules are in [`../AGENTS.md`](../AGENTS.md).

## Verified on an Ubuntu 26.04 host: unmodified Linux 6.12.120 (2026-12-06)

- `epass-dev doctor`, `configure`, `build`, `tests` and `smoke` pass on the
  kernel.org 6.12.120 tree, with `JOBS=6`. The build takes about 4 minutes
  and has no warnings; `uname -r` is `6.12.120`.
- `smoke` loads the 34 programs of the 33 `core-rs/bpftests` objects: the
  kernel accepts 28 with ePass off and the same 28 with ePass on, ePass
  compiled 33 programs and loaded the original for 1 (`asm.c` uses `ecall`,
  which ePass does not support), and none that the kernel accepts without ePass
  was rejected with it. The other 6 are rejected by the kernel with and without
  ePass.
- The Ubuntu guest boots the same kernel (BTF, BPF LSM, both 9p mounts, 40 GiB
  disk growth) and gives the same counts with
  `sudo /artifacts/epass_load /artifacts/objs/*.o`. `dmesg` reports no BPF
  errors. With `LIBBPF_EPASS_KERNEL=1` the load fails with `EINVAL`, because
  the stock kernel has no `BPF_F_EPASS`.

## Verified on an Ubuntu 26.04 host: in-kernel ePass on Linux 6.12.120 (2026-12-08)

- ePass `dev` with this change, Rust 1.93.1 only: the release workspace build and
  every `check.sh` gate pass.
- ePass-kernel `linux-6.12-epass`: `epass-dev doctor`, `configure`, `build`,
  `tests`, `smoke`, `image`, `vm` and `ssh` pass with `JOBS=8`; the build has no
  warnings (the Rust core included) and boots as `6.12.120-epass+`, with
  Rust/ePass/BTF enabled.
- The smoke and Ubuntu guests both pass the kernel selftest with no failure.
  `dmesg` reports no ePass or BPF errors; the only warning is the kernel's
  Spectre notice when the selftest enables unprivileged BPF.

## Verified on an Ubuntu 26.04 host: in-kernel ePass with verifier hints on Linux 6.12.120 (2026-12-08)

- ePass-kernel `linux-6.12-epass` with the three hint commits: `epass-dev doctor`,
  `configure`, `build`, `tests` and `smoke` pass with `JOBS=8`; the build has no
  warnings and boots as `6.12.120-epass+` with Rust, ePass, hints and BTF enabled.
  `image`, `vm` and `ssh` were not re-run for this change.
- The smoke guest passes the kernel selftest with no failure (147 checks), so
  does a build with KASAN, lock proving and atomic-sleep debugging, whose `dmesg`
  reports nothing.
- The kernel also builds without warnings with each other combination of
  `CONFIG_BPF_EPASS` and `CONFIG_BPF_HINTS`.

## Verified on a fresh Ubuntu 26.04 host: in-kernel ePass on Linux 7.2.8, the earlier base (2026-11-30)

- ePass `dev`, Rust 1.93.1 only: the release workspace build and every
  `check.sh` gate pass (87 tests, one intentionally ignored by the suite).
- ePass-kernel `refactor/kernel` (`7df08f17c`, now the tag `linux-7.2.8-epass`): builds without warnings and
  boots as `7.2.8-epass+`, with Rust/ePass/BTF enabled.
- The smoke and Ubuntu guests both pass the kernel selftest: **56 passed,
  0 failed**.
- Ubuntu cloud-init, SSH, both 9p mounts and 40 GiB disk growth work. `dmesg`
  reports no ePass or BPF errors.
- The patched bpftool loads the `core-rs/bpftests/simple1.c` XDP object in
  baseline, userspace, kernel opt-in, and kernel `mode=always` modes, with
  matching translated and JIT sizes.

Build and validation logs are under `~/.local/share/epass-dev/logs/`.
