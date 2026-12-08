# ePass v2 acceptance (M8)

## Linux 6.12.120 with verifier hints (2026-12-08)

The branch `linux-6.12-epass` now also carries verifier hints (`CONFIG_BPF_HINTS`, enabled by
`kernel/configs/epass.config`; [`kernel/README.md`](../../kernel/README.md#verifier-hints)): three
commits after the generated core, and a fourth that makes a forced pass fail closed. The kernel was built as in the section below (the evaluation
guests' configuration plus `epass.config`, now with `CONFIG_BPF_HINTS=y`); the hint suite of
[`eval/hints/`](../../eval/hints/) ran in its disposable-QEMU harness, the acceptance sample in an
Ubuntu guest as below.

| Check | Result |
|---|---|
| Both options off (`BPF_EPASS=n`, `BPF_HINTS=n`) | `kernel/bpf`: 49 of 51 objects compile to the same code as unmodified 6.12.120; `verifier.o` differs in `check_btf_info` (the ePass record hooks' stubs, as before the hints) and `syscall.o` only in constants derived from `sizeof(union bpf_attr)` (208 bytes) |
| Attribute sizes | `BPF_PROG_LOAD` takes 208 bytes with hints, 192 with only ePass, 152 with neither (and for every other command); each field of later kernels, the ePass fields without ePass and the hint fields without hints are rejected with the errno of unmodified 6.12.120, in all four configurations |
| Neither requested, vs unmodified 6.12.120 | the 3,341 programs of the kernel's BPF selftests: 3,338 identical (verdict, errno, instructions, states, message), 3 differ only in a BTF type id in the message. Verifier logs at level 2, kernel addresses and BTF ids masked: the 330 test programs of `eval/hints` all identical; of the 3,341 selftest programs 3,325 identical, 15 differ in constants of the kernel build (BTF type ids and addresses that the programs load as immediates), 1 in the verified instruction count of a program whose count varies from load to load on the unmodified kernel too (`test_cls_redirect_subprogs`: 59,980 in 580 of 600 loads, otherwise 59,971, 59,984 or 59,993). Acceptance sample (331 programs of the known-good set): verdict, errno and verified instructions equal, apart from one program that the full run could not load because of a pinned map |
| Hints, no ePass request, vs the hint prototype's kernel | every result of the hint suite identical: 246 single loads of the headline, negative, contract, hole and mutation-test sets, and the fuzz sets (199,800 + 93,000 + 48,000 loads, each also with a checkpoint at every prune point, and 42,000 more), 0 violations; two deliberately unsound variants of the hint code rebuilt on the branch are caught as on the prototype (16 and 76 violations); real programs: the best record sets of 56 rejected `tracexec` programs and 32 BCF programs give the recorded verdicts and instruction counts (88 of 88) |
| ePass, no hints, vs `23538b2` (the branch before the hints) | selftest: every earlier check passes; acceptance sample in the same guest: verdict, errno, verified instructions, `func_info`, `line_info` and ePass outcome equal for 331 of 331 programs in the optin, kernel, user and always runs; the xlated hashes differ for programs with helper or kfunc calls only, by the call-target offsets of the two kernel builds (checked instruction by instruction) |
| Hints with ePass requested | selftest: a `GENERALIZE` record of a rewritten program is dropped and nothing else changes; contracts move with their functions and still reject a violating call or exit; a contract goes with a function ePass leaves out; malformed records are rejected as without ePass; records apply unchanged when ePass keeps the original. Hint suite: no unsafe program accepted, the fuzz sets find 0 violations; 11 loads that a too-wide record made fail pass, and 11 loads that needed their records fail |
| CAP_BPF and CAP_NET_ADMIN only (no CAP_SYS_ADMIN, no CAP_PERFMON: the verifier checks speculation and hides pointers) | the negative, contract and holes sets and the core fuzz set (199,800 loads), with and without an ePass request: no unsafe program accepted, 0 violations. Every load that is accepted fully privileged and rejected here is a program the verifier rejects without hints too in this mode (speculation checks: "tried to add from different maps, paths or scalars"); other differences are messages of the speculation checks for programs rejected anyway, instruction counts, a read of uninitialised stack, and freplace, which needs more than CAP_BPF |
| A forced pass fails closed | malformed `func_info`/`line_info` and every kind of unusable hint record get the verifier's errno under a forced policy; a second thread flipping a `func_info` record between malformed and well-formed during 20,000 loads under a forced policy got the original program loaded 1,310 times before the fix and 0 times after |
| KASAN, lock proving, atomic-sleep debugging | the selftest (147 checks) and the hint suite with and without an ePass request: same results as the release build, `dmesg` without a report |

## Linux 6.12.120 (2026-12-08)

Kernel: Linux 6.12.120 with ePass (OrderLab/ePass-kernel `linux-6.12-epass`, `6.12.120-epass+`,
`CONFIG_BPF_EPASS=y`, clang 21 / `LLVM=1`, Rust 1.93.1), built from the configuration of the
unmodified 6.12.120 evaluation guests plus `kernel/configs/epass.config` (the two configurations
differ only in Rust, ePass and the release suffix). Guests: QEMU/KVM, Ubuntu 24.04 minimal cloud
image, 4 vCPUs, 6 GiB; the reference is an unmodified 6.12.120 guest with the same base
configuration.

### Procedure

1. `scripts/dev/epass-dev` with `EPASS_KERNEL_TREE` on the branch: `configure`, `build`, `tests`,
   `smoke` (the kernel selftest), `image`, `vm`, `ssh` (in the cloud guest the selftest again).
2. The programs: the 6.12.120 known-good set of the evaluation, 2,645 programs (690 objects) that
   the unmodified kernel accepts with veristat. `epass_accept` (`kernel/tests/build.sh`) loads each
   program on its own with ePass-libbpf and records the verdict, the errno, the verified
   instruction count and hashes of what the kernel kept (xlated instructions, `func_info`,
   `line_info`; map ids and kernel addresses that differ between two loads are normalised). It
   loads 2,430 of them on the unmodified kernel; the others need what veristat sets up (attach
   targets, struct_ops maps), and fail identically in every run below.
3. Runs, each on a clean bpffs:
   - **vanilla**: unmodified 6.12.120, no ePass;
   - **optin**: the ePass kernel, policy `mode=optin`, no ePass in the loader;
   - **kernel**: `mode=optin`, `LIBBPF_ENABLE_EPASS=1 LIBBPF_EPASS_KERNEL=1 LIBBPF_EPASS_GOPT=verbose=2`
     (in-kernel ePass, requested);
   - **user**: `mode=optin`, `LIBBPF_ENABLE_EPASS=1 LIBBPF_EPASS_GOPT=verbose=2` (the libbpf hook on
     the same kernel: the reference output);
   - **always**: `mode=always`, no ePass in the loader.

### Results

| Check | Result |
|---|---|
| optin, nothing requested, vs vanilla | 2,645 of 2,645: same verdict and errno; 2,430 accepted, all with the same verified instruction count |
| kernel mode: accepted without ePass, rejected with it | 0 of 2,430 (none gained) |
| kernel mode: ePass outcome | 2,496 compiled, 11 loaded unchanged after an ePass failure, 138 without an ePass outcome (the load fails before the verifier or ePass is skipped) |
| always: accepted without ePass, rejected with it | 0 of 2,430; output equal to kernel mode for 2,429 |
| kernel output vs the libbpf hook's | identical for 2,417 programs (instructions and records) |

The differences between the kernel's output and the hook's, by cause:

| Programs | Kernel | Hook | Cause |
|---|---|---|---|
| 10 | original | compiled | the kernel preset's 64 MB compiler heap (programs of 2,400 to 43,000 instructions; the hook has 4 GB) |
| 1 | original | compiled | a helper call in code that never runs, unknown to the program type: the kernel knows its helpers, the hook accepts unknown calls |
| 1 | original | compiled | 79,684 instructions, over the kernel preset's 65,536: loaded unchanged |
| 1 | compiled | compiled | the same instructions; the program's arena globals sit at a different user address in each load |

The kernel's helper facts are the verifier's prototypes, the hook's are ePass's built-in table.
They differ for 32 of the 211 helpers: return classes for 29 (the built-in table has wrong
pointer/scalar classes for a few ids and lacks the socket, storage and per-cpu pointer returns),
and `bpf_get_cgroup_classid` takes no argument in some program types. A verifier prototype that
leaves an argument unchecked (`bpf_trace_printk`'s format arguments, the flags of
`bpf_get_branch_snapshot`) gets it as an optional argument, so it stays live. None of these
differences changed the output of a program of this set.

**Selftest** (`epass_selftest`): 94 of 94 checks pass in the initramfs, in the cloud guest and on
the acceptance kernel (kernel output byte-identical to user space for straight-line code, a loop,
bpf-to-bpf calls with and without BTF, a callback, a function ePass leaves out, `void` calls before
a shared exit; the attribute layout and the fields of later kernels; the refusal of IR; policies;
an unprivileged loader).

**Fields of later kernels** (`epass_selftest foreign`, the same on the unmodified kernel and on the
ePass kernel, with and without `BPF_F_EPASS`): `fd_array_cnt` `-EINVAL`, `signature`,
`signature_size`, `keyring_id` and anything past the ePass fields `-E2BIG`.

**Kernel context.** Stack use is measured by clearing the unused stack before each phase of a load
and finding the deepest written word afterwards (a temporary measurement build, never committed).
Over the set (4,082 compilations), the deepest whole `BPF_PROG_LOAD` with ePass uses 8,464 bytes of
16,384 (7,240 below the glue's call; the compiler never calls the page allocator, see
`kernel/README.md`), and about the same under memory pressure, where reclaim runs during the loads:
8,424 with the loader in a memory cgroup at its limit, 8,432 with swap as well, 8,512 under global
reclaim in a 1 GB guest with swap. No compilation entered reclaim; the glue's reservation did, at its
own depth (4.2 KB). The verifier alone, on the same programs without ePass, uses 3,624, 5,144, 7,168
and 6,424 bytes in the same four settings. Before the reservation (the core allocating with
`kvmalloc` from its own depth) the same runs reached 9,816, 11,816, 12,576 and 12,008 bytes; the
allocator's part was up to 4.3 KB (memcg reclaim writing to swap through the block layer). The core's
static bound is checked by `core-rs/scripts/check.sh`. On the measurement build a compilation takes at most 0.5 s
(the largest program, 12,231 instructions; 0.58 s before the reservation), and all 4,082 together
take 28.7 s (28.6 s before); 331 of 4,082 run a second time with a larger reservation, none a third. A long compilation yields and stops on a fatal signal (`epass_selftest interrupt`,
65,000 instructions, 37 ms of compilation and 6 ms of verification): of 10 loaders killed in the
middle of such loads, 8 were inside the compiler (it returned `-EINTR`), and each died at most
5.3 ms after `SIGKILL` (119 ms of a 310 ms compilation on the KASAN kernel). A kernel with KASAN, lock proving and atomic-sleep debugging runs the selftest and
the kernel, user and always runs of the set with a `dmesg` free of reports; the only warning in
any run is the Spectre notice when the selftest enables unprivileged BPF.

The full-corpus repetition (the BCF set and the compiler matrix) is not part of this report.

## Linux 7.2.8, the earlier base (2026-09-30)

Kernel: Linux 7.2.8 with ePass (OrderLab/ePass-kernel `refactor/kernel`, now the tag `linux-7.2.8-epass`; `7.2.8-epass+`, `CONFIG_BPF_EPASS=y`, clang 21 / `LLVM=1`), in an incus VM (Ubuntu noble, 16 vCPUs, 16 GiB). This integration is superseded by the Linux 6.12.120 branch above. The raw results are in [acceptance-results.csv](acceptance-results.csv).

### Procedure

1. Build and boot the kernel in the VM ([kernel/README.md](../../kernel/README.md)).
2. Build the test tools on the host (all static). This produces:
   - `epass_selftest` and `p1.blob`;
   - `bpftool` (ePass-bpftool on ePass-libbpf);
   - `epass_logs`.

   ```bash
   kernel/tests/build.sh /tmp/tb <linux-7.2.8-epass checkout>   # its uapi headers
   ```

3. Build the test objects. `vmlinux.h` must come from the VM's kernel.

   ```bash
   sudo incus exec epass-vm -- bpftool btf dump file /sys/kernel/btf/vmlinux format c > test/progs/vmlinux.h
   make -C test -k $(grep -oE '^output/[^:]+\.o' test/Makefile)
   cp test/progs/kernel_samples/*.o test/output/
   ```

4. In the VM, as root:

   ```bash
   ./epass_selftest .                                  # kernel ABI, policy, IR
   ./epass_selftest stress falco/prog*.txt             # in-kernel ePass on Falco
   ./acceptance.sh output/*.o > results.csv            # accepted sets, four modes
   LIBBPF_ENABLE_EPASS=1 LIBBPF_EPASS_KERNEL=1 LIBBPF_EPASS_GOPT=verbose=2 \
       ./epass_logs $(accepted objects)                # per-program ePass outcome
   dmesg | grep -iE 'BUG:|Oops|WARNING:|call trace'    # must be empty
   ```

`acceptance.sh` loads every object with `bpftool prog loadall` in four modes:

| Mode | How |
|---|---|
| base | no ePass |
| user | ePass in libbpf (`LIBBPF_ENABLE_EPASS=1`) |
| kernel | ePass in the kernel, requested by libbpf (`LIBBPF_EPASS_KERNEL=1`, which sets `BPF_F_EPASS`) |
| always | ePass in the kernel for an unmodified load (policy `mode=always`) |

### Results

**Accepted sets are unchanged** (the exit criterion):

| | base | user | kernel | always |
|---|---|---|---|---|
| objects accepted (of 111) | 81 | 81 | 81 | 81 |
| lost vs. base | — | 0 | 0 | 0 |
| gained vs. base | — | 0 | 0 | 0 |

- **CORRECT_PROGS** (`test/test.py`): 69 of the 70 objects build against 7.2's headers; `progs/libbpf/kprobe.bpf.c` uses a `struct filename` field that 7.2 renamed. All 69 are accepted in all four modes.
- The 30 objects rejected at base are rejected in every mode, for reasons unrelated to ePass:
  - the program itself fails verification (the `compile_speed` objects: "R2 invalid zero-sized read"; `libbpf_lsm`: return value out of range; deliberately unbounded loops);
  - the object is an old kernel sample whose section names libbpf 1.x can't map to a program type (`socket1`, `xdp_fwd`, …).

**ePass ran on every program.** The 81 accepted objects contain 121 programs. In-kernel ePass compiled all 121; none failed open, and all were then accepted by the verifier. `epass_logs` reads the ePass lines the kernel appends to each program's verifier log. Six objects can't be loaded by this simple loader, identically with and without ePass, so they're covered by the bpftool run only.

**Policy and ABI** (`epass_selftest`): 56 of 56 checks pass.

- **Byte-identity.** The kernel's ePass output is byte-identical to userspace ePass for the same input. The test compares the verifier's view (xlated instructions) of both. This was checked:
  - with default options, gopt (`verbose`, `isa=v1`, `ra_colors=4`) and popt;
  - on a loop program;
  - on IR-blob input.
- **Rejections that return `-EPERM`:**
  - a loader asks for a denied pass, or disables a forced one;
  - popt is sent under `user_popt=0`;
  - IR is sent under `ir=0` or `mode=off`.
- **`mode=off`** leaves requested programs untouched. **`mode=always`** and forced passes run ePass without a request.
- **Other errors.** Invalid policies are refused, and the policy is left unchanged. Bad gopt or popt returns `-EINVAL`, with the reason in `log_buf`. Corrupt IR is rejected.
- **Fail-open.** An unsupported program (bpf-to-bpf call) fails open: the original program loads, and the log says why.

**Falco** (`epass_selftest stress`, 339 programs plus the index file, loaded as raw tracepoints):

- In-kernel ePass compiles 337. The two callback programs and the index file fail open.
- The whole corpus takes about 0.6 s in the kernel.
- The programs' map fds are stale (they were captured elsewhere), so the verifier rejects most of them after ePass. This run checks the compiler, not acceptance.

**dmesg:** clean after every run. No BUG, Oops, WARNING or call trace.

### Measurements

Sizes are summed over the 81 objects accepted in all modes (121 programs), as reported by `bpftool prog show`:

| | xlated bytes | vs. base | JIT-ed bytes | vs. base |
|---|---|---|---|---|
| base | 54,136 | | 32,800 | |
| user (libbpf) | 54,208 | +0.13% | 33,229 | +1.31% |
| kernel / always | 53,440 | −1.29% | 32,882 | +0.25% |

Per object, kernel ePass versus base (xlated):

| Smaller | Unchanged | Larger |
|---|---|---|
| 38 objects (best: `counter_loop3` −54%, `msan1` −33%, `mask` −30%) | 24 objects | 19 objects (worst: `tengjiang_xdp` +29%, `complex2` +14%) |

**Kernel versus userspace.** Kernel ePass produces smaller code than userspace ePass on the same objects because its facts are better. Helper arities come from the verifier's own prototypes: arguments that are `ARG_DONTCARE`, such as `trace_printk`'s format arguments, aren't live. Userspace uses ePass's built-in table, which keeps optional arguments live.

**Where ePass grows code.** The inputs are clang `-O2` output. The largest growth is a return value that is the same constant on many paths, e.g. `w0 = 2` set once at entry, then several early `goto exit`. SSA turns it into `phi(2, 2, 2, 2, 1)`, and SSA-out materializes the constant on every incoming edge. Hoisting repeated constant phi inputs into a dominator would remove this. That's the next codegen item; correctness is unaffected.

### Not covered

- **Unsupported programs fail open** and load unchanged:
  - bpf-to-bpf calls and callbacks (`BPF_PSEUDO_FUNC`);
  - module kfuncs (`fd_array`).
- **CO-RE.** In kernel mode, programs that carry `core_relos` in `BPF_PROG_LOAD` keep their original instructions; these are light skeletons, since normal libbpf applies CO-RE in userspace. With a forced pass they're rejected with `-EOPNOTSUPP`.
- **Option keys.** The old harness's gopt `cgv2` is a v1 option and is invalid in v2 (`-EINVAL`). Use the v2 keys in [USAGE.md](USAGE.md#global-options-gopt).
