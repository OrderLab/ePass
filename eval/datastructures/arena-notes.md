# BPF arena and the map heap on vanilla Linux 6.12.120: facts and source references

Source references are to the Linux 6.12.120 tree (`$EVAL_KSRC/linux-6.12.120/`, read by hand); "measured" points to a file under `results/`.
Where a 7.2.8 behaviour is mentioned it was read from the 7.2.8 tree, not measured by these probes.

## Who may allocate (the question that decides the harness)
- `bpf_arena_alloc_pages` / `bpf_arena_free_pages` are registered with `KF_TRUSTED_ARGS | KF_SLEEPABLE` (`kernel/bpf/arena.c:587-588`),
  for `BPF_PROG_TYPE_UNSPEC` (`:598`).  The verifier refuses a call from a non-sleepable program with
  `program must be sleepable to call sleepable kfunc %s` (`kernel/bpf/verifier.c:12964-12966`).
  7.2.8 has non-sleepable variants (`KF_ARENA_*`, irq_work free), 6.12 does not.
- Measured (`results/probes/arena_ctx_per_prog.txt`, source `probes/arena_ctx.bpf.c`): accepted in `syscall`, `lsm.s/file_open`, `uprobe.s`, `iter.s/task`;
  rejected with exactly that message in `xdp`, `tc`, `kprobe`, `raw_tp`, `fentry`, `lsm`, `iter/task`.  (`fentry.s/security_file_open` fails for an
  unrelated reason: "security_file_open is not sleepable"; `struct_ops.s` needs an attach target, not tried further.)
- The harness (`src/dsbench.c::open_obj`) already forces **every** object to `BPF_PROG_TYPE_SYSCALL` + `BPF_F_SLEEPABLE` and runs it with `BPF_PROG_TEST_RUN`
  (the only sleepable program type with a synchronous run API; syscall programs "can only be sleepable").  So the arena, the map-heap (B, C, D variants), the native
  list/rbtree/hash object and every probe run in the same context on 7.2.8 and on 6.12: **no program type or attach point had to change**.
  The load statistics of the run (`dsbench -L`, not staged) show `type` 31 (= BPF_PROG_TYPE_SYSCALL) for all 179 loaded programs.

## Creation limits (measured `results/probes/arena_map_limits.txt`, source `kernel/bpf/arena.c:98-130`)
- `key_size = value_size = 0`, `max_entries != 0` (page count), `BPF_F_MMAPABLE` mandatory, only `BPF_F_SEGV_ON_FAULT | BPF_F_NO_USER_CONV` allowed besides it (`:100-105`), `map_extra` page aligned (`:108`).
- `max_entries * 4096 <= 4 GiB` (`:113`): 1,048,576 pages OK, +1 gives E2BIG.  The user range must not cross a 4 GiB boundary (`:116`): ERANGE.
- Kernel window: `get_vm_area(SZ_4G + GUARD_SZ)`, `GUARD_SZ = round_up(1 << (sizeof(insn.off)*8), 2*PAGE_SIZE)` = 64 KiB, so 32 KiB each side (`:40-41,55`).

## Allocation / free behaviour (measured `results/probes/arena_fault.txt`)
- `arena_alloc_pages` (`:431-500`): `page_cnt > page_cnt_max` fails, a fixed address must be page aligned and inside the window, otherwise `mtree_alloc_range` (maple tree), then
  `bpf_map_alloc_pages` which calls `alloc_pages_node(order 0)` once per page (`kernel/bpf/syscall.c:485-515`), then `vm_area_map_pages`.  There is no bulk or non-sleepable path.
  Measured: fixed-address alloc works, a second alloc at the same address returns NULL, 65 pages in a 64-page arena return NULL, a 64-page alloc succeeds only in an empty arena.
- A freed page reads 0 and drops stores; never-populated pages in the 4 GiB window read 0 (the exception-table fixup clears the destination register of a faulting `PROBE_MEM32` load and skips it:
  `arch/x86/net/bpf_jit_comp.c:1325-1332`; no stderr stream and no dmesg report exists on 6.12).  `bpf_arena_free_pages` of a never-allocated range is ignored.
  The freed page is handed out again by the next 1-page allocation (same address).
- Side observation, not investigated: in one shared arena a 64-page allocation returned page 1 (range [1,64], one page beyond `max_entries`) after a sequence containing a 0-page allocation and a
  free of a never-allocated range (`results/probes/arena_fault_shared_arena.txt`); fresh arenas behave (`arena_fault.txt`).  The benchmark does neither.

## Verifier / JIT facts that mattered
- `addr_space_cast` needs an arena map referenced by the program (`kernel/bpf/verifier.c:14889`: "addr_space_cast insn can only be used in a program that has an associated arena"): the PROLOGUE trick is still needed (measured: `wa_A_noprologue`).
- Only one arena per program, CAP_BPF+CAP_PERFMON, JIT mandatory (`:19830-19848`).  Sign-extending loads from arena are rejected (`:20615`); clang-21 `-mcpu=v3` output does not use them, and `-mcpu=v4` objects of A and B also load (`results/probes/v4_probe.txt`).
- x86 JIT of an arena access: one `mov reg,[src+r12+off]` with r12 = kernel window base, `mov esi,esi` for the 32-bit truncation (`results/deref_x86.txt`, same shape as 7.2.8).
- ctx stores: 6.12 `__check_ptr_off_reg(fixed_off_ok=false)` for PTR_TO_CTX (`verifier.c:5513-5531`) rejects `r6 += 24; *(u64*)(r6+0) = r0`, which clang emits for `c->ns = ...` in the arena objects (measured `wa_A_noctxbarrier`: "dereference of modified ctx ptr R6 off=24 disallowed"); the `CTX()` barrier fixes it.

## may_goto / can_loop
- 6.12 expands `may_goto` in `do_misc_fixups` into `ldx r_ax,[fp-8]; jeq r_ax,0,out; sub; stx` (`verifier.c:21206-21223,21510-21518`), i.e. a plain 65535-iteration counter with
  5 x86 instructions per iteration (`mov r10,[rbp-0x20]; test; je; sub r10,1; mov [rbp-0x20],r10`), no timed slow path.  7.2.8's JIT output is 9 instructions (7 executed) per iteration with a call on the slow path (6.12 loop: `results/innerloop_list_find.txt`; the 7.2.8 JIT dump is not staged).
- Without `can_loop` the 64K-trip loops do not verify: p_alloc fails with `The sequence of 8193 jumps is too complex.` after 212,893 processed instructions (`verifier.c:189,1754`: `BPF_COMPLEXITY_LIMIT_JMP_SEQ = 8192`), i.e. the jump-sequence limit trips before the 1M instruction limit E hit on 7.2.8 (`results/probes/wa_probe.txt`).

## Map heap limits
- `BPF_MAX_VAR_OFF = 1 << 29` (`include/linux/bpf_verifier.h:16`); a map-value access with a variable offset needs `umax_value < BPF_MAX_VAR_OFF` of the *register* (`verifier.c:5497`; the constant instruction offset is added separately).
  Measured (`results/probes/heap_size_probes.txt`, `heap_size_probes2.txt`): masked form with `HEAP_BYTES` up to 512 MiB loads and runs; 1 GiB fails (`R1 unbounded memory access`).
  The compare-and-trap form needs a barrier on 6.12 (clang rewrites `o > LIMIT` as `(o - C) <u K` on a copy of `o`, whose bound 6.12 does not carry back; without the barrier even an 8 MiB heap fails with
  "math between map_value pointer and register with unbounded min value is not allowed"); with the barrier it works up to 512 MiB - 64.
