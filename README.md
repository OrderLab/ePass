# ePass

[![Build ePass](https://github.com/OrderLab/ePass/actions/workflows/build.yml/badge.svg)](https://github.com/OrderLab/ePass/actions/workflows/build.yml)

ePass is an SSA-based compiler framework for eBPF programs. It lifts eBPF
bytecode into an SSA IR, runs passes under an administrator policy, and lowers
the IR back to bytecode for the kernel verifier and JIT.

**v2** (branch `dev`) is a rewrite whose core is `no_std`, so the same
source runs in userspace and, on a kernel branch, inside the Linux kernel. By default it runs in
userspace, on an unmodified Linux 6.12.120. It's in [`core-rs/`](core-rs/), the design is in
[`docs/design.md`](docs/design.md), and the plan is in
[`docs/v2/MILESTONES.md`](docs/v2/MILESTONES.md). The old C core under
`deprecated/core/` is historical reference.

## Architecture

```text
bytecode or IR blob ─▶ lift / decode + validate ─▶ SSA IR ─▶ passes (policy + popt)
                    ─▶ codegen (regalloc, SSA-out, frame, layout, relax) ─▶ bytecode ─▶ verifier
```

- `core-rs/epass-core`: `#![no_std]`, no dependencies, no panics, fallible
  allocation everywhere. The same sources build into the kernel. Its C ABI is
  `epass_compile` (`core-rs/epass-core/include/epass.h`).
- `core-rs/epass-capi`: `libepass.a`/`.so` for userspace loaders.
- `core-rs/epasstool`: CLI for ELF objects, dump files, `.epir` text and IR blobs.
- `core-rs/epass-repair`: two drivers that load programs in the running kernel.
  `epass-load` reads the verifier's log after a rejection, plans a repair,
  recompiles and reloads. `epass-tune` searches for directives that lower the
  verifier's work. See `docs/v2/USAGE.md`.
- `core-rs/epass-interp`: reference interpreter. All of codegen is tested
  against it.
- `third-party/ePass-libbpf` (branch `refactor/kernel`): libbpf that runs ePass
  before loading, and remaps `func_info`/`line_info`.
- `third-party/ePass-kernel` (OrderLab/ePass-kernel at `836136f`, the first commit of its
  branch `linux-6.12-epass`): unmodified
  Linux 6.12.120, the kernel the development workflow builds and boots. ePass runs in userspace:
  the libbpf hook (`LIBBPF_ENABLE_EPASS=1`) and `libepass`. [`kernel/userspace/`](kernel/userspace/)
  has the loader and test build for this kernel.
- The in-kernel integration is the branch `linux-6.12-epass` of OrderLab/ePass-kernel: the same
  Linux 6.12.120 with ePass inside `BPF_PROG_LOAD`, selected with `EPASS_KERNEL_TREE`
  ([`kernel/README.md`](kernel/README.md)). It runs the current core under the policy in
  `/proc/sys/kernel/bpf_epass_policy`, and loaders pass options in new `BPF_PROG_LOAD` fields. The
  kernel takes bytecode only; the IR is a user-space format. `kernel/sync-core.sh` and
  `kernel/tests` belong to it. It supersedes the earlier Linux 7.2.8 integration (ePass-kernel
  tag `linux-7.2.8-epass`). The same branch carries verifier hints (`CONFIG_BPF_HINTS`): records a
  loader attaches to `BPF_PROG_LOAD` as checked advice, invariants (a value's range at an
  instruction, applied only if the verifier's own value already lies inside it) and contracts (the
  ranges of a global function's arguments and return value, checked at every call and exit). They
  are a research prototype with stated soundness conditions; `epass-tune --records` searches for
  invariant records on the unmodified program and stores them in the object, ePass-libbpf sends
  them ([`docs/v2/USAGE.md`](docs/v2/USAGE.md#repair-and-search-drivers-epass-repair)); and
  when ePass rewrites a program in the kernel its invariants are dropped and its contracts move
  with their functions ([`kernel/README.md`](kernel/README.md#verifier-hints),
  [`eval/hints/`](eval/hints/)).

## Build and test

ePass is built and tested with one Rust toolchain, 1.93.1, pinned in
[`rust-toolchain.toml`](rust-toolchain.toml); rustup installs it on first use.
CI and the kernel build use the same toolchain.

```bash
cd core-rs
cargo build --release
./scripts/check.sh        # tests, clippy, no_std, kernel intrinsics, C ABI smoke test

cd ../third-party/ePass-libbpf/src && make -j   # links core-rs libepass.a
```

To build and boot the kernel and run the user-space path against it in a guest
(`configure`, `build`, `tests`, `smoke`), see
[`docs/DEV_ENVIRONMENT.md`](docs/DEV_ENVIRONMENT.md).

## Quick start

```bash
T=core-rs/target/release/epasstool
$T read -s prog -o out.txt prog.o               # compile an ELF program to dump format
$T read -F asm prog.txt                         # dump in, assembly out
$T read --gopt verbose=2 --popt dump_ir prog.o  # show the IR in the log
$T lift prog.txt -o prog.epir && $T read prog.epir -F asm

sudo LIBBPF_ENABLE_EPASS=1 LIBBPF_EPASS_GOPT=verbose=2 ./my_loader prog.o
```

## Documentation

- [Kernel development environment and QEMU guests](docs/DEV_ENVIRONMENT.md)
- [Usage: CLI, options, policy, libbpf, tests](docs/v2/USAGE.md)
- [C ABI](docs/v2/ABI.md)
- [IR v2](docs/v2/IR.md)
- [Writing passes](docs/v2/WRITING_PASSES.md)
- [Design](docs/design.md) and [milestones](docs/v2/MILESTONES.md)
- [Falcolib build notes](docs/FALCOLIB_BUILD.md)
- [Evaluation](eval/README.md): scripts, our own benchmark sources and result tables;
  third-party corpora are fetched by scripts, not stored
- v1 docs (archived): [docs/v1/](docs/v1/)

## Status

- Done:
  - the v2 core (lifter, IR, passes, codegen);
  - the C ABI, epasstool, and libbpf userspace mode;
  - the semantic and structural test gates (M0–M6);
  - the kernel integration on Linux 6.12.120 (M7, branch `linux-6.12-epass` of the kernel, with
    the current core; [report](docs/v2/ACCEPTANCE.md)): the selftest passes with kernel output
    byte-identical to user space, programs with subprograms and callbacks are compiled in the
    kernel, and on the 6.12.120 known-good set no program that loads without ePass is rejected with
    it. The earlier Linux 7.2.8 integration (ePass-kernel tag `linux-7.2.8-epass`) is superseded.
- Programs with subprograms (bpf-to-bpf calls, callbacks taken with
  `ld_imm64` `BPF_PSEUDO_FUNC`, exception callbacks) and `may_goto` are
  compiled one function at a time, in userspace (epasstool, libbpf) and in
  the kernel (`linux-6.12-epass`). Not supported yet:
  recursion; a function that needs an ePass stack slot while one of its frame
  addresses reaches code whose reach in that frame cannot be bounded; without
  kfunc prototypes from the loader, a subprogram that may pass an incoming
  register on to a kfunc. Such programs fall back to the original.
- In-VM acceptance (M8, [report](docs/v2/ACCEPTANCE.md)):
  - Linux 6.12.120 with the in-kernel integration, on the 2,645 programs of the 6.12.120
    known-good set: under `mode=optin` a load that does not ask for ePass gets the verdict and
    the verified instruction count of the unmodified kernel; nothing that loads without ePass is
    rejected with it, in kernel mode or under `mode=always`; the kernel's output equals the
    libbpf hook's wherever both compile;
  - earlier base, Linux 7.2.8: the set of accepted objects is unchanged in userspace, kernel and
    `mode=always` runs (81 of 111; all 69 CORRECT_PROGS);
  - libbpf and bpftool support kernel mode, and dmesg stays clean.

## Contact

Feel free to open an issue or email <xiangyiming2002@gmail.com>.
