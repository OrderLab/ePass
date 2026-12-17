# Run-time validation passes

Three passes check at run time what the verifier proved, or what a helper or the program type promises:
`helper_check`, `ret_range` and `assert`. They are off by default, run in the Instrument phase, work in
both hosts (the libbpf hook and the in-kernel host, where an administrator can force them:
`+helper_check`, `+ret_range`), and stop a violating execution with `throw`: the program returns
`throw_ret` (gopt, default 0) after `lower_throw` has released the ring-buffer reservations that are
outstanding there. In a subprogram, `throw` returns `throw_ret` from that subprogram to its caller, which
goes on (as for every `throw`).

Each check has one of two forms (option `indep`):

* **cooperative** (default): a plain compare and branch. The verifier removes it at load time when it can
  decide the compare and nothing else reaches the throw block; such a check costs nothing at run time and
  protects nothing if the verifier's belief about the value is wrong.
* **independent** (`indep`, `indep=1`, `indep=xor`, `indep=rand`): the compare is made on a copy of the
  value that the verifier has been made to forget, with the idioms of the `forget` pass (a 4-byte stack
  round trip of the value plus one, minus one, for a value that provably has at most 31 significant bits:
  a stored 0 would come back as a known 0 when the verifier knows the value is 0; otherwise the xor
  identity with an uninitialised ePass slot; `indep=xor` always the latter; `indep=rand` the xor identity
  with `bpf_get_prandom_u32()` instead of the slot). The
  check always executes. For a scalar the code after the check uses the checked copy, so what the verifier
  accepts afterwards rests on the check rather than on its own belief (exceptions below).

They are ports of the C prototype's validation code (`pointer_check`'s helper part in the kernel copy,
`add_constraints` and the older `add_constraint` pass); the last section says what changed.

## `helper_check`

**Property.** For every call of a helper that the table covers:

* *arguments* (before the call): an argument that every prototype of the helper id declares as a pointer
  that may not be NULL is not 0; a size argument (`ARG_CONST_SIZE`) lies in `[1, BPF_MAX_VAR_SIZ - 1]`,
  `ARG_CONST_SIZE_OR_ZERO` in `[0, BPF_MAX_VAR_SIZ - 1]`;
* *return value* (after the call), 64-bit signed: in `[-MAX_ERRNO, size]` for `probe_read_str`,
  `probe_read_kernel_str`, `probe_read_user_str`, `get_stack` and `get_task_stack` (`size` is the value of
  the size argument of that call); in `[-MAX_ERRNO, 0]` for the helpers whose documented result is
  "0 on success, or a negative error" and whose implementation returns only 0 or an errno constant
  (Linux 6.12.120: `skb_store_bytes`, `l3_csum_replace`, `l4_csum_replace`, `get_current_comm`,
  `skb_set_tunnel_key`, `skb_set_tunnel_opt`, `skb_change_type`, `xdp_adjust_head`, `xdp_adjust_meta`,
  `msg_pull_data`, `skb_get_xfrm_state`, `ringbuf_output`).

**Where the bounds come from.** Fixed facts only, never this program's verifier state:
`core-rs/epass-core/src/passes/helper_contract.rs` is generated from the kernel sources by
`core-rs/scripts/gen_helper_contract.py <kernel tree> <out.rs> [report.tsv]`, whose docstring states the
rules. A helper id with several prototypes (per program type) gets a check only when it holds for all of
them. `BPF_MAX_VAR_SIZ` and `MAX_ERRNO` are read from the same tree. The length rule is the verifier's own
assumption (`do_refine_retval_range`); the errno rule is the documented contract, admitted only when every
`return` in the implementation is `0` or `-E...`. Pointer kinds that the verifier also satisfies with a
`PTR_TO_BTF_ID` (which can be NULL at run time; such helpers test for NULL themselves) are not checked.

**Not covered.** Helpers returning pointers (map values, sockets, ...; no range to check), `RET_VOID`
helpers, the 29 helpers documented as "0 or negative error" whose implementation returns a computed value
(`map_update_elem`, `probe_read_kernel`, ... : the report lists each with the expression), all other
`RET_INTEGER` helpers, `get_smp_processor_id` (its bound `nr_cpu_ids` is a run-time value), kfuncs, and
the memory-size relation between a pointer and its size argument (the size of the object behind a pointer
is not a prototype fact). The table is for 6.12.120; for another kernel, regenerate it.

**Where checks are placed.** In the main function only, unless `sub` is given: `throw` in a subprogram
returns `throw_ret` to the caller, which goes on as if the subprogram had returned that value, so the check
would not stop the program, and the caller would run a path the original never takes (the verifier then
often rejects it: a result that means success, state the subprogram was to set up). No check is placed
where the program may hold a reference that `throw` cannot release: after `sk_lookup_tcp`,
`sk_lookup_udp`, `skc_lookup_tcp`, `kptr_xchg`, `ringbuf_reserve_dynptr`, inside a spin lock, and after any
kfunc call (the facts do not say which kfuncs acquire an object, an iterator or the RCU read lock); the
verifier rejects a program that can exit holding one. `lower_throw` releases `ringbuf_reserve`
reservations, so those do not prevent a check. Calls skipped this way are counted at `verbose`.

**Independent form, per check.** *Result* checks: the copy replaces the call's result everywhere after
the call. *Size* checks: the compare is on a copy, but the call keeps the original value: the prototype's
bound (`BPF_MAX_VAR_SIZ - 1`) is far above the size of the memory behind the pointer, which the verifier
also needs, so the verifier's acceptance of the call still rests on its own range. *Non-NULL* checks: the
compare is on `p + z`, where `z` is 0 at run time and an unknown scalar in `[-1, 2^32-2]` to the verifier
(the stack round trip of 1, minus 1); the call keeps `p`. This needs a register type that allows
arithmetic with an unknown scalar, so the argument kinds that accept a constant map pointer or a socket
(`q` in the table, for example the map argument of `map_lookup_elem`) keep the cooperative form. Measured
on 6.12.120 with small hand-written programs: a load as root keeps the `p + z` compare for the
context, a frame address, a map value and a global variable, where the plain compare on a map value or a
global is removed; a load with `CAP_BPF` alone refuses both a pointer compare the verifier cannot decide
("pointer comparison prohibited": also the plain compare on a context or frame pointer) and the
`p + z` arithmetic ("unknown scalar with mixed signed bounds"). Non-NULL checks therefore need a loader
with `CAP_PERFMON`; for others use `noptr`.

**Options** (`,`-separated): `args` and/or `ret` (default both), `ids=<id>[+<id>...]` (only these helper
ids), `indep[=1|xor|rand]`, `noptr` (no non-NULL checks), `sub` (also subprograms), `noelide` (no static
discharge). Example: `helper_check(ret,ids=45+114+115,indep)`.

**Static discharge.** A non-NULL check on a frame address, the context, an `ld_imm64` map or map value,
or a value that a dominating `if v == 0` / `if v != 0` already excluded (also through `v + constant`), and
a size bound that a constant or the `Magnitude` analysis proves, are not emitted. The `verbose` log counts
checks emitted and discharged.

## `ret_range`

**Property.** Every `ret` of the main function returns a value in the range the verifier's
`check_return_code` (6.12.120) allows for the program type and expected attach type:
cgroup_sock_addr `[1,1]` for `*_recvmsg`/`*_getpeername`/`*_getsockname`, `[0,3]` for `inet{4,6}_bind`,
`[0,1]` otherwise; cgroup_skb `[0,3]` on egress, `[0,1]` otherwise; cgroup_sock, sock_ops, cgroup_device,
cgroup_sysctl, cgroup_sockopt, sk_lookup, netfilter `[0,1]`; tracing `fentry`/`fexit` `[0,0]`, `iter`
`[0,1]`; kprobe session `[0,1]`; lsm_cgroup `[0,1]`. A `ret` of no value (`ret undef`: the function
never sets r0, e.g. a void struct_ops callback) gets no check.

**Where the bounds come from.** The program type and attach type come from the host's facts
(`Facts::prog_type`, `Facts::attach_type`; C ABI: `epass_facts.prog_type`, and
`expected_attach_type` with the flag `EPASS_FACTS_ATTACH_TYPE`). The kernel host passes the program type;
without the attach type the pass uses the union over the attach types of the type (cgroup_sock_addr and
cgroup_skb `[0,3]`, tracing and kprobe nothing), so it never stops a program the verifier accepts. The
libbpf hook and the repair drivers pass both.

**Not covered.** LSM programs other than lsm_cgroup (the range depends on the hook), struct_ops, raw
tracepoints, exception and timer callbacks, subprograms. A tail call does not return: the called program's
exit returns to the caller's hook, and `ret_range` checks it against the called program's own type and
attach type. A value that is legal for the called program's hook but not for the caller's (the case of
CVE-2024-50063, which Linux now prevents by refusing tail calls between programs attached to different
hooks) is stopped only by an explicit range forced on the called program.

**Independent form.** The program returns a copy of the value that the verifier has forgotten, checked
just before the exit, so the verifier's acceptance of the exit rests on the check; it explores the throw
path, so `throw_ret` must be in the range (the pass warns when it is not).

**Options:** `min=<i64>`, `max=<i64>` (a range to enforce instead of the facts' range, e.g. the XDP
actions `ret_range(min=0,max=4)`), `type=<n>`, `attach=<n>` (facts for a host that has none),
`indep[=1|xor|rand]`.

## `assert`

**Property.** User-given constraints: at instruction `at` of the original program, register `reg` lies
in the given bounds. An item in a subprogram stops only that subprogram (it returns `throw_ret` to its
caller).

`assert(at=<insn>,reg=<r>[,umin=<u64>][,umax=<u64>][,smin=<i64>][,smax=<i64>][,eq=<v>][,indep[=1|xor|rand]];...)`

At a call, `reg=1..5` is an argument (checked before the call) and `reg=0` the returned value (checked
after it); at an exit, `reg=0` is the returned value; at any other instruction, the operand whose value the
lifter recorded as held in `reg`. An item that names no instruction, or a register the instruction does not
read, is an error (the compile fails). As with `clamp`, `at` indexes the whole program and only the function
that contains it applies the item.

**Where the bounds come from.** From the user or a tool. The repair driver's `clamp` items (`size:`,
`nonnull:`, `const:`) are the same kind of check with bounds read from a verifier log. An item whose range
is the verifier's own is cooperative by nature: in the default form the verifier removes it, and it cannot
catch an error in the verifier's inference. With `indep` the item is an always-executing check of an
owner-stated range: the compare is on a forgotten copy, and the instruction (or every reader of a call's
result) uses the copy, so the verifier's acceptance of what follows rests on the stated range (a range
wider than what the verifier needs there makes it reject the program).

## What the verifier does with the checks

A load with `CAP_BPF` hard-wires every conditional jump whose outcome the verifier knows and removes the dead
code (`opt_hard_wire_dead_code_branches`, `opt_remove_dead_code`): a compare goes when the verifier can
decide it and nothing else reaches its target. So, in the cooperative form:

* **A check derived from the verifier's own inferred range does not protect against an error in that
  inference, and the verifier removes it whenever it can prove it.** That covers the size checks of
  `helper_check` (the verifier has proven the size range before it accepts the call), the `ret_range`
  checks with the facts' range (it proved that range at every exit), the length checks of `helper_check`
  when the size argument is a constant (it set the result's maximum to that size), and a non-NULL check on
  a pointer of a type the verifier knows to be non-NULL (6.12.120 `reg_not_null`: map value, map key,
  memory, buffer, socket types, constant map pointer, trusted BTF pointer).
* Checks stay when the verifier cannot decide them: the errno checks (the verifier assumes nothing about a
  `RET_INTEGER` result), the length checks with a variable size, a non-NULL check on a pointer type
  `reg_not_null` does not list (packet pointers; context, frame and function pointers, which ePass
  discharges itself unless they come from memory or a subprogram's parameters), `ret_range` with an
  explicit range the verifier does not enforce, `assert` items the verifier cannot prove; and, by layout
  accident, a decided check whose throw block is shared with a check the verifier explores.
* In the independent form every emitted check stays. The verifier explores each throw path, so the throw
  must be acceptable there: `throw_ret` must be in the program type's return range, and a `throw` taken
  while the program holds a reference other than a ring-buffer reservation is rejected (`helper_check`
  places no check there; `assert` and `ret_range` do not look), and in a very large program the extra
  explored paths can exceed the verifier's limits. The slot costs 8 bytes of stack: a function whose
  frame (with ePass's own slots and spills, along the deepest call chain) has no room left cannot be
  compiled (the loader then loads the original program; a forced pass rejects the load). The xor idiom
  with the slot reads uninitialised stack, which needs a privileged load; `indep=rand` does not.

## Relation to the C prototype

* `pointer_check`'s `helper_check` (kernel copy) compared each pointer argument with 0 and with the
  verifier's `umin`/`umax` of that register, read from the verifier-information channel. The bounds now come
  from the prototype; the verifier's range of a pointer register describes its offset, not its address, so
  that part is not carried over; return values were not checked there. Its other half (`alu_check`, pointer
  arithmetic on a NULL-able pointer) is not part of these passes.
* `add_constraints` was a stub whose comment and `struct verifier_constraint` define three categories
  (helper argument, helper return value, program return value) and three types (range, constant, set of
  constants), "given by the verifier"; nothing produced them. Helper constraints from prototypes are
  `helper_check`, the program return value is `ret_range`, user constraints are `assert` (range and
  constant; a set of constants is not ported). The older `add_constraint` pass returned 1 on a violation;
  these passes `throw`.
* The eCall heap (`translate_ecall`, eCall 0 "init heap"): see `arena_lower`; a v1 program that used it
  writes its heap against the arena API (`__arena` pointers, `bpf_arena_alloc_pages`/`free_pages`) and lets
  `arena_lower` place it in an array map.
