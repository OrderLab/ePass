# kernels: stock test kernels and guests

Everything that needs a kernel runs on **vanilla Linux 6.12.120** (the evaluation kernel). 6.6.163, 6.18.66 and 7.2.8 appear only
where a table compares kernels (6.6 and 6.18 as extra columns, 7.2.8 as the newer verifier that certifies guards and as the
source of the unmodified libbpf, bpftool and veristat). The kernels are **stock**: no ePass options, no Rust, no patches (patched
kernels used for specific experiments live in `../hints/` and `../cost/`).

Paths, ports and tool locations are set in [`../env.sh`](../env.sh); nothing here hard-codes them.

## Contents

| path | what |
|---|---|
| `kernels.tsv` | the kernel tarballs used: version, URL, sha256, signature URL |
| `fetch-kernels.sh` | download, verify (signed checksum list, pinned sha256, `.tar.sign`) and unpack into `$EVAL_KSRC` |
| `config/<series>.config` | the kernel configuration used for 6.12, 6.6 and 6.18 (final, after `olddefconfig`) |
| `config/eval.fragment`, `config/6.18-extra.fragment` | the options we asked for, merged over a base configuration to obtain those |
| `scripts/kcfg.sh`, `kbuild.sh`, `kcheck.sh` | install a configuration, build (out of tree, clang 21 with `LLVM=1`), check the required options |
| `scripts/mkart.sh`, `mkart.py` | per-series artifacts: `vmlinux.h` from the built kernel's BTF, libbpf headers of that tree, helper and kfunc lists |
| `scripts/kfunc-diff.py` | kfunc names registered in the 7.2.8 tree but not in 6.12 / 6.6 (source scan) |
| `scripts/mkinitrd.sh` | the small busybox initramfs that mounts the cloud image's root file system |
| `vm.sh`, `gssh`, `gscp` | create, boot, stop and reset guests; ssh and scp into them |
| `smoke/`, `guest-smoke.sh` | smoke programs, a static loader (`evsmoke`) and the script that runs them in a guest |
| `modtest/` | an out-of-tree module that registers a kfunc, and a BPF program that calls it |
| `results/` | `kfunc-diff-vs-7.2.8.txt` (144 names missing in 6.12, 224 in 6.6), `helpers-6.12.txt` (212 helpers, ids 0 to 211; the set is the same in 6.6) |

## Host requirements

x86-64 Linux with KVM, `qemu-system-x86_64`, `qemu-img`, `cloud-localds`, `curl`, `gpg`, `xz`, `ssh`, `busybox-static`, clang/LLD 21
(`$EVAL_LLVM_BIN`), `pahole` 1.31, `bpftool` (the one built by `../corpus/matrix/build-tools.sh`), a C compiler, `flex`, `bison`, `libelf`,
`libssl` headers. Disk (measured on the unpacked trees): 1.5 to 1.7 GB of sources and 3.2 to 3.5 GB of build tree per version, plus a 40 GB
(virtual, sparse) overlay per guest. The build times below are from a 16-core host.

## 1. Fetch and verify the sources

```sh
. eval/env.sh
kernels/fetch-kernels.sh                    # $EVAL_KVER_6_12 and $EVAL_KVER_6_6
kernels/fetch-kernels.sh 6.18.66 7.2.8      # further versions listed in kernels.tsv
```

Checks, all of which must pass: the clearsigned `sha256sums.asc` of the release directory verifies against the kernel.org checksum
autosigner key (fingerprint pinned in the script; the key is fetched by WKD into a private `GNUPGHOME`); the tarball's sha256 equals
the line in that list and the value pinned in `kernels.tsv`; `linux-<v>.tar.sign` verifies over the decompressed tar with the
stable-kernel maintainer's key (fingerprint pinned). Neither key is web-of-trust certified: trust rests on the HTTPS/WKD origin plus
the pins. The 6.12.120 and 6.6.163 sources were verified this way when the guests were built (the checksum list named them as the
latest long-term releases of their series on the day). `fetch-kernels.sh` itself has not been run since it was parametrised; the
signature step expects the maintainer key for every version, and stops with a message if a tarball is signed by someone else.

| version | sha256 of `linux-<v>.tar.xz` |
|---|---|
| 6.12.120 | `00cef364529fbbb19aa0b69b28292af615d60d395caff411c76c753e3292ac24` |
| 6.6.163 | `08ca57ee614714958ffc6aa6451e34fb96fc398001e7e16ff7fc6dbfccb94688` |
| 6.18.66 | `ec20b4abccab56c0656ae93aa869d650b3436edb6a88cf557b66fb44911811a9` |
| 7.2.8 | `12e8d5a973d1ad7c5a5c69882e4022b131ed715db7003fdcd760ddf8c3e51941` |

## 2. Configure and build

```sh
kernels/scripts/kcfg.sh 6.12 && kernels/scripts/kbuild.sh 6.12      # then the same for 6.6 (and 6.18 if needed)
kernels/scripts/kcheck.sh 6.12                                       # required options present?
kernels/scripts/mkart.sh 6.12                                        # vmlinux.h, libbpf headers, helper/kfunc lists
```

* **Toolchain**: `LLVM=1` with `$EVAL_LLVM_BIN` first in `PATH` (clang 21.1.8, LLD 21.1.8, pahole 1.31). Both 6.12 and 6.6 build with 0
  warnings, 70 to 170 s at `-j10`. Rust is off. `uname -r` is exactly `6.12.120` / `6.6.163` (no local version suffix).
* **Configuration**: `config/<series>.config` is the result of merging `config/eval.fragment` over a base configuration of the
  repository's development kernel (x86-64 defconfig plus the repository's boot-driver fragment, Rust and ePass options off), then
  `olddefconfig`, `mod2yesconfig` (every `=m` becomes `=y`; the guests have no module files) and `olddefconfig` again. `kcfg.sh` installs the
  committed file; setting `EVAL_KCONFIG_BASE` to a base file redoes the derivation (that branch has not been re-run since).
  Requested options that are on in both 6.12 and 6.6: `BPF_SYSCALL`, `BPF_JIT`, `DEBUG_INFO_BTF` (DWARF5), `IKCONFIG_PROC`, `CGROUP_BPF`,
  `BPF_LSM` (with `lsm=landlock,yama,bpf,integrity`), kprobes/uprobes/fprobe, function tracer and direct calls, `BPF_KPROBE_OVERRIDE`,
  `NET_CLS_BPF`, `NET_ACT_BPF`, `XDP_SOCKETS`, `LWTUNNEL_BPF`, `NETFILTER_BPF_LINK`, IMA, and a set derived from the kernel's own
  selftest configuration. Not in 6.6: `SCHED_CLASS_EXT` (sched_ext is 6.12 and later) and `NETKIT` (6.7 and later).
* **Left at upstream defaults on purpose**: `kernel.unprivileged_bpf_disabled=2`, `BPF_JIT_ALWAYS_ON` off, `bpf_stats_enabled=0`, preemption
  `PREEMPT_NONE` with `PREEMPT_DYNAMIC` (use `EVAL_APPEND=preempt=full` for another mode), KASLR on.
* **Left out on purpose**: SELinux/AppArmor, lockdown (it selects `MODULE_SIG`, which taints on every `insmod`), `BPF_PRELOAD`, `TEST_BPF`,
  debug/lockdep/KASAN, and the tunnel and bonding drivers (built in, they create fallback devices and the guest's network wait stalled).
* **Artifacts** (`$EVAL_KART/<series>/`): `vmlinux.h`, `config`, `bpf_helper_defs.h` and `bpf/*.h` (generated by the kernel's own build),
  `helpers.txt`, `kfuncs.txt`, `SHA256SUMS`, links to the sources and headers. Compile a BPF object against a kernel:

  ```sh
  "$EVAL_CLANG" -target bpf -O2 -g -mcpu=v3 -D__TARGET_ARCH_x86 -I $EVAL_KART/6.12 -I $EVAL_KART/6.12/bpf \
      -I $EVAL_KHDR/6.12/include -c x.bpf.c
  ```

* **External module against a tree**: `make -C modtest VER=6.12` (module name `evmod`; the kernel is clang-built, so the module must be too).

## 3. Guests

```sh
kernels/vm.sh keygen          # once: a login key for the guests, at $EVAL_GUEST_KEY (never committed)
kernels/vm.sh image           # once: Ubuntu 24.04 minimal cloud image, sha256 pinned
kernels/vm.sh up g612a        # overlay + cloud-init seed on first use, boot in the background, wait for ssh (about 10 s)
kernels/gssh g612a 'uname -r'
kernels/gscp g612a ./prog ./x.bpf.o :~/eval/       # a path starting with ':' is on the guest
kernels/vm.sh down g612a      # also: status, reset, console
```

| guest | kernel | vCPU / RAM | use |
|---|---|---|---|
| `g612a`, `g612b`, `g612c`, `g612d` | 6.12.120 | 6 / 8 GB, 4 / 6 GB, 4 / 6 GB, 3 / 4 GB | main runs; `g612c` for quiet timing |
| `g66`, `g66b` | 6.6.163 | 4 / 6 GB, 3 / 4 GB | older-kernel column |
| `g6666` | 6.6.66 | 3 / 4 GB | the point release that broke one program set (see `../cost/`) |
| `g618` | 6.18.66 | 4 / 6 GB | newer-LTS column |
| `g728` | 7.2.8 | 4 / 6 GB | the newer verifier; no configuration is committed for it (see below) |

SSH ports are `EVAL_PORT_<name>` in `env.sh` (127.0.0.1 only). Each guest has its own qcow2 overlay (40 GB virtual) on the read-only
base image, its own seed and host key. There are no 9p shares: copy files with `gscp`. The guest user has passwordless sudo; use
`~/$EVAL_GUEST_DIR/<topic>` as the working directory and `/sys/fs/bpf/<topic>` for pinned objects. The boot command line is
`root=LABEL=cloudimg-rootfs rootfstype=ext4 rw rootwait console=ttyS0,115200n8 net.ifnames=0 lsm=landlock,yama,bpf,integrity panic=10`
with `-accel kvm -cpu host -kernel <bzImage> -initrd cloud.cpio.gz`. A guest has python3, curl, wget, taskset and ip, but no compiler,
perf, strace or tcpdump. snapd and the apt/motd/fstrim timers are masked so a guest is quiet. `sudo reboot` works (about 10 s); a
kernel panic reboots after 10 s.

The newer verifier of the certificate and version-induced experiments ran in the repository's own development guest (a kernel built
from the `third-party/ePass-kernel` submodule, 7.2.8 with the ePass hook off; a comparison of its verifier sources with vanilla 7.2.8
found the exploration code identical). A vanilla 7.2.8 guest can be built with `kcfg.sh`/`kbuild.sh` from a configuration of your own
choice; none is committed and none was measured here.

## 4. Smoke test

```sh
kernels/smoke/build.sh                  # objects and the static loader into $EVAL_KERNELS/smoke (needs mkart.sh and EVAL_LIBBPF_STOCK)
make -C kernels/modtest VER=6.12        # optional: the module step
kernels/guest-smoke.sh g612a            # log: $EVAL_LOGS/smoke-g612a.txt
```

`evsmoke` is a static loader (libbpf 1.8) that loads and, where the kernel allows it, runs one program of each type. BPF programs are
loaded **only inside guests**. What the original runs showed on 6.12.120 (guests `g612a`/`g612b`) and 6.6.163 (`g66`), unless stated:

* load and `BPF_PROG_TEST_RUN`: XDP (retval 2), socket filter (42), cgroup skb (1, also attached to a throw-away cgroup), fentry (attach,
  then `bpf_fentry_test1..8` fire it), LSM (`lsm/socket_create`: loads, attaches, fires on `socket()`), `SEC("syscall")` (context round trip).
  LSM programs have **no `BPF_PROG_TEST_RUN`** (`lsm_prog_ops` is empty); fentry only runs after it is attached; syscall programs take `ctx_in` only.
* attach only: kprobe, kretprobe, `kprobe.multi`, uprobe, syscall tracepoint, raw tracepoint, fexit, fmod_ret, kprobe with `bpf_override_return`;
  struct_ops (`tcp_congestion_ops`) registers and unregisters; the IMA helper loads; a module kfunc is callable from a syscall program.
* **6.12 only**: `BPF_MAP_TYPE_ARENA` exists; `bpf_arena_alloc_pages` is KF_SLEEPABLE and is rejected from XDP (`program must be sleepable to
  call sleepable kfunc`), accepted from a sleepable `syscall` program; `may_goto` loads and an endless loop is cut by the iteration budget
  (the test run takes 1.6 to 2.2 ms; the budget itself, 8,388,608 iterations per invocation, was measured in `../datastructures/`); sched_ext is present. 6.6 rejects all three with `EINVAL`.
* **Call frames: 8 on both** (main program plus 7 nested calls; the 9th is rejected with `the call stack of 9 frames is too deep`).
  Tail-call limit 33, complexity limit 1,000,000 instructions and 64 states: the same as in the 7.2.8 tree (source).

A fresh run of `guest-smoke.sh` on a 6.12.120 guest, after the scripts were parametrised, gave `core-summary PASS`, `trace-summary PASS`,
the arena and `may_goto` results above, the struct_ops registration and a maximum of 8 call frames, with taint 0. The module step was not
re-run (the module was not rebuilt after the rename); 6.6 and the original 7.2.8 comparison were not re-run.

## 5. What differs between 6.12 and the 7.2 guest (things an experiment trips over)

Measured in guests unless marked (src) for a source reading.

1. **Call frames 8, not 16** (src for 7.2.8). Deep subprogram chains and outlining that load on 7.2.8 fail with `the call stack of N frames is too deep`.
2. **Narrower acceptance.** Kernel selftest programs written for newer kernels dominate the failures (missing kfuncs, newer opcodes,
   arena misuse); the real-world sets load unchanged. The per-program numbers are in `../corpus/`.
3. **kfuncs**: 144 kfunc names of the 7.2.8 tree do not exist in 6.12 (224 in 6.6): arena reserve, `bpf_res_spin_lock*`, `bpf_task_work_schedule*`,
   `bpf_stream_*`, several dynptr kfuncs, `bpf_rbtree_left/right/root`, many `scx_bpf_*` (`results/kfunc-diff-vs-7.2.8.txt`). **Nine are renamed with an
   `_impl` suffix in 6.12** (`bpf_obj_new_impl`, `bpf_obj_drop_impl`, `bpf_percpu_obj_new_impl`, `bpf_percpu_obj_drop_impl`, `bpf_list_push_front_impl`,
   `bpf_list_push_back_impl`, `bpf_rbtree_add_impl`, `bpf_refcount_acquire_impl`, `bpf_wq_set_callback_impl`); a program built against 7.2.8 headers
   fails with `kfunc 'bpf_obj_new' is referenced but wasn't resolved`. 6.6 has the `_impl` names too, and no `bpf_wq_*`, `bpf_iter_bits/css/task/task_vma`,
   `bpf_crypto_*`, `bpf_arena_*`, `scx_bpf_*`.
4. **Opcodes**: `may_goto` needs 6.9 or later (`EINVAL` on 6.6); atomic load-acquire/store-release are rejected by 6.12 and 6.6; `-mcpu=v4` code runs on both.
5. **Arena**: 6.12 only, and its allocation kfuncs are sleepable-only there (7.2.8 has non-sleepable variants).
6. **No `BPF_PROG_TEST_RUN` for LSM programs**, on any of these kernels.
7. **Kernel configuration**: the options listed in section 2 are on in the guests here; a guest without them cannot load cgroup, LSM, syscall-tracepoint or
   sched_ext programs.
8. **Preemption** is `PREEMPT_NONE` (dynamic) here. Say so next to any timing.
9. Verifier log line `processed N insns (limit 1000000) max_states_per_insn M total_states T peak_states P mark_read R` has the same format as on 7.2.8 as
   far as the corpus scripts parse it; other message texts were not diffed.

## 6. Notes

* `bpftool feature probe` reports `struct_ops` as unavailable on 6.6; that is a probe false negative (`bpftool struct_ops register` works).
* `rmmod` of a module whose kfunc a BPF program used returns EBUSY for 1 to 2 s after the program's fd is closed (deferred free); retry.
* Loading any out-of-tree module sets taint 4096 until reboot; a clean boot is taint 0.
* SSH host keys are per guest (`known_hosts.<name>` next to the key); `vm.sh reset` removes the entry. Console logs are appended across boots and grow.
* The first-round comparison of the whole 4,883-program reference set on 6.12 and 6.6 (82.0 % and 76.1 % of the programs that 7.2.8 accepts still
  load) is not reproduced here: its scripts and inputs are superseded by the compiler matrix in `../corpus/matrix/`.
