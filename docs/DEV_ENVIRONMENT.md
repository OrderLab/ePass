# Kernel development environment

The v2 kernel work uses **`refactor/kernel` in both repositories**. The earlier
userspace Rust implementation remains on the `dev` branch. Use this checkout
directly; no additional worktrees are needed:

```text
~/ePass/                   ePass refactor/kernel; helpers and these notes
~/ePass-kernel/            ePass-kernel refactor/kernel (Linux 7.2.8)
~/.local/share/epass-dev/  kernel build, VM disks, SSH key, test tools and logs
```

This checkout's submodules are initialized at their recorded revisions,
including its kernel submodule. The helpers use the sibling kernel checkout
above; `EPASS_KERNEL_TREE` can select the submodule instead.

## Rust migration

The kernel integration requires Rust: `CONFIG_BPF_EPASS` depends on
`BPF_SYSCALL && RUST`. The shared compiler has already been migrated on
`refactor/kernel`:

- `core-rs/epass-core` is `#![no_std]`, dependency-free, uses fallible allocation
  through a host interface, and exports `epass_compile`.
- `epass-std` provides userspace allocation, time and logging; `epass-capi`
  supplies the userspace C library.
- Kernel C glue supplies the kernel host callbacks and calls the same Rust
  core. `kernel/sync-core.sh <kernel-tree>` copies the shared source into
  `kernel/bpf/epass/`; the text parser is omitted from the kernel build.
- All 37 source modules and the ABI header match between the prepared v2
  checkout and the generated kernel copy, at core revision `4b4100a`.

This migration is absent from `dev`; its `epass-ir` crate uses `std`. Historical
MSan, counter and masking passes are not in the v2 pass registry. bpf-to-bpf
calls/callbacks remain unsupported; optional processing can fall back to the
original bytecode. See the v2 `kernel/README.md` for policy and CO-RE limits.

The old `dev` core shifts direct r10-relative loads/stores when adding stack
space, while arithmetic-derived pointers keep their old offsets (D9 in
`docs/design.md`). V2 keeps the original frame fixed and places its own slots
below every original access, including pointers passed to helpers. The
`regression_helper_stack_pointer_with_pass_slot` semantic test checks a
helper-written buffer alongside a pass-owned slot and register spills; when
the original buffer reaches offset -512, compilation returns `NoStack`.

## Toolchains

The prepared host uses Rust **1.93.1**, including `rust-src`, rustfmt, Clippy,
rust-analyzer, and `x86_64-unknown-none`; Rust **1.85** is installed for the MSRV gate. Rust
1.93.1 uses LLVM 21.1.8, matching the Clang/LLVM/libclang 21 packages. Bindgen
0.72.1 and pahole supply generated bindings and BTF.

The wrapper sources `~/.cargo/env`, selects `/usr/lib/llvm-21/bin`, and invokes
Kbuild with `LLVM=1`. Overrides are available through `EPASS_RUST_TOOLCHAIN`
and `EPASS_LLVM_BINDIR`. Kernel output is kept out of the source tree.

For another Ubuntu 26.04 host, install the system dependencies:

```bash
sudo apt-get update
sudo apt-get install -y build-essential bc bison flex clang llvm lld \
  libclang-dev llvm-21-dev bindgen libelf-dev libssl-dev libbpf-dev \
  zlib1g-dev libzstd-dev libcap-dev libncurses-dev pkg-config cmake ninja-build \
  cpio rsync dwarves gdb qemu-system-x86 qemu-utils cloud-image-utils \
  busybox-static python3 shellcheck
```

Install Rust through [rustup](https://rustup.rs/), then:

```bash
rustup toolchain install 1.93.1 --profile default --component rust-src \
  --target x86_64-unknown-none
rustup component add rust-analyzer --toolchain 1.93.1
rustup default 1.93.1
rustup toolchain install 1.85 --profile minimal --target x86_64-unknown-none
```

These tools follow the [kernel Rust quick start](https://www.kernel.org/doc/html/latest/rust/quick-start.html).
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

`configure` merges `x86_64_defconfig`, the kernel's `epass.config`, and
`scripts/dev/qemu.config`. It enables Rust, ePass, BTF, serial, virtio, ext4,
and 9p; required boot drivers are built in. It disables `MODVERSIONS` and
checks that Rust/ePass stayed enabled after Kconfig resolution.

`smoke` boots a disposable BusyBox initramfs under QEMU/KVM, runs the static
kernel selftest, and returns failure on a failing test, panic or timeout. It
needs no guest disk, network or host root privileges. It compares kernel and
userspace output and exercises bytecode/IR input, verifier logs, errors and
administrator policies.

The Ubuntu 24.04 guest provides a persistent development shell:

```bash
scripts/dev/epass-dev image
scripts/dev/epass-dev vm
# In another terminal:
scripts/dev/epass-dev ssh
scripts/dev/epass-dev ssh 'sudo /artifacts/epass_selftest /artifacts'
```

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
`rust-project.json` and `compile_commands.json` in the kernel build directory;
point rust-analyzer and your C editor at those files.

The source and disk paths are configurable with `EPASS_SOURCE`,
`EPASS_KERNEL_TREE`, and `EPASS_DEV_DIR`; see `epass-dev --help`.

For the complete v2 compiler gates:

```bash
cd ~/ePass/core-rs
cargo build --release --workspace --locked
./scripts/check.sh
```

Agent onboarding and checkout rules are in [`../AGENTS.md`](../AGENTS.md).

## Verified on this host (2026-11-19)

- ePass `dev` (`e18bf4a`): release workspace build and tests pass; Clang's BPF
  backend and `epasstool` successfully process `test/progs/simple1.c`.
- ePass `refactor/kernel` (based on `e62bcce`): release build and all structural
  gates pass, including 87 tests, Clippy, bare-metal builds, Rust 1.85 and C ABI.
  One test is intentionally ignored by the upstream suite.
- ePass-kernel `refactor/kernel` (`7df08f17c`): builds and boots as
  `7.2.8-epass+`, with Rust/ePass/BTF enabled.
- Both QEMU guests pass the kernel selftest: **56 passed, 0 failed** each.
- Ubuntu cloud-init, SSH, both 9p mounts, 40 GiB disk growth and GDB attachment
  work. No guest kernel errors were reported by `dmesg`.
- The patched bpftool loads the sample XDP object in baseline, userspace,
  kernel opt-in, and kernel `mode=always` modes; all four succeed with matching
  translated and JIT instruction sizes.

Build and validation logs are under `~/.local/share/epass-dev/logs/`.
