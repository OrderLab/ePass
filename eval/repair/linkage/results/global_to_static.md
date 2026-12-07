# Step 3: global -> static, what it repairs on Linux 6.12.120

Kernel: **vanilla 6.12.120** , stock static veristat (libbpf 1.8). Patcher: tools/btf_flip.py `--static` (BTF `info` word of the FUNC entry; hidden-visibility needs no change). Selection (tools/mk_s3.py): every program whose baseline load on 6.12 is rejected with a message at a call to a global function (`Caller passes invalid args into func#N`), inside a function the log says was validated as global (`Validating X() func#N`), or at a call of a global function with a lock/preemption held (results/baseline_612.csv, loc = global_callsite / in_global / global_lock). Variants per program: `involved` = the function named by the log -> static; `all` = every global function the program reaches -> static; `single` = each global function alone (programs with 2..8 reachable global functions). Raw: results/raw/s3.6.12.jsonl, results/s3_variants.csv, results/s3_programs.csv.

Sets: ref (reference objects, 6.12 verdicts), bcf (BCF dataset, distinct objects), old (original evaluation programs incl. `custom__b2b`, `custom__test_asm`), bpfix (the 235 BPFix fixtures), and **matrix_extra** (supplement: objects of the compiler matrix's other compile configurations -Os/-Oz/gcc whose 6.12 rejection is at/inside a global function; named `cfg~object`). The matrix_extra rows come from compilations in which the compiler did not inline a function that is global in the source; they are many configurations of few source programs, so the table also gives distinct source programs.

## 1. Population and outcome

| set | rejected with a global-located message | repaired: loads after flipping (involved, all or a single function) | still rejected | instructions processed of the repaired programs (min / median / max) |
|---|---|---|---|---|
| ref | 46 | 18 | 28 | 3 / 17 / 2153 |
| bcf | 27 | 0 | 27 | - |
| old | 11 | 8 | 3 | 17 / 85 / 182 |
| bpfix | 4 | 4 | 0 | 8 / 54 / 144 |
| matrix_extra | 86 | 79 | 7 | 11 / 106 / 152 |
| **all** | 174 | 109 | 65 | |

matrix_extra distinct source programs: 25, repaired in at least one configuration: 22 (every configuration of the same program behaves the same except a few that are not rejected for a global-function reason in some configurations: see the CSV).

## 2. By cause of the baseline rejection (classification of the verifier log)

| cause of the rejection with global linkage | programs | repaired by the flip | still rejected after the flip |
|---|---|---|---|
| rejected inside the global function: it relies on a fact only the caller knows (NULL-ness, bounds, initialisation) | 79 | 45 | 34 |
| global rule: pointer argument to void / unsized type | 35 | 35 | 0 |
| arguments at the call site do not match the global prototype | 27 | 10 | 17 |
| global rule: function does not return int/enum (void, pointer, struct) | 18 | 11 | 7 |
| global function called with a lock / preemption disabled | 9 | 5 | 4 |
| unsupported combination of arg: tags | 6 | 3 | 3 |

## 3. Programs that are still rejected after the flip: message after the flip

If the verifier now rejects with the same message the failure was never about linkage; a different message means the global-function check was hiding a further problem.

| outcome | message after flip | programs |
|---|---|---|
| same message as baseline | RN !read_ok | 21 |
| same message as baseline | RN offset is outside of the packet | 6 |
| different message | invalid read from stack RN off=N size=N | 4 |
| different message | RN !read_ok | 4 |
| different message | RN invalid mem access 'scalar' | 3 |
| different message | dereference of modified ctx ptr RN off=N disallowed | 2 |
| different message | function calls are not allowed while holding a lock | 2 |
| same message as baseline | variable ctx access var_off=(N; N) disallowed | 2 |
| different message | old state: frameN: RN_rw=scalar() RN_r=scalar(smin=N,smax=umax=umaxN=N | 2 |
| same message as baseline | at the time of BPF_LD_ABS|IND RN != pointer to skb | 2 |
| different message | Caller passes invalid args into func#N ('glob_match') | 1 |
| different message | At program exit the register RN has smin=N smax=N should have been in  | 1 |
| different message | sleepable helper bpf_copy_from_user#N in non-preemptible region | 1 |
| different message | kernel func bpf_copy_from_user_str is sleepable within non-preemptible | 1 |
| different message | write into map forbidden, value_size=N off=N size=N | 1 |
| different message | RN cannot write into rdonly_mem | 1 |
| different message | dereference of modified dynptr_ptr ptr RN off=N disallowed | 1 |
| different message | RN invalid mem access 'ptr_or_null_' | 1 |
| same message as baseline | release kernel function bpf_task_release expects refcounted PTR_TO_BTF | 1 |
| different message | cannot access ptr member module with moff N in struct btf_mod_pair wit | 1 |
| different message | same insn cannot be used with different pointers | 1 |
| same message as baseline | math between map_value pointer and register with unbounded min value i | 1 |
| different message | invalid bpf_context access off=N size=N | 1 |
| different message | variable ctx access var_off=(N; N) disallowed | 1 |
| different message | The sequence of N jumps is too complex. | 1 |
| different message | BPF program is too large. Processed N insn | 1 |
| different message | old state: frameN: RN_rw=scalar() RN_r=Pscalar(id=N,smin=sminN=N,smax= | 1 |

## 4. The repaired programs (non-matrix_extra; each: baseline message -> after flip)

| set | object | program | baseline rejection | flip | instructions processed after |
|---|---|---|---|---|---|
| ref | st__arena_htab.bpf.o | arena_htab_llvm | Caller passes invalid args into func#1 ('htab_update_elem') | involved: htab_update_elem | 2153 |
| ref | st__arena_htab_asm.bpf.o | arena_htab_asm | Caller passes invalid args into func#1 ('htab_update_elem') | involved: htab_update_elem | 2047 |
| ref | st__dynptr_fail.bpf.o | test_dynptr_reg_type | Caller passes invalid args into func#1 ('global_call_bpf_dyn | involved: global_call_bpf_dynptr | 6 |
| ref | st__exceptions.bpf.o | exception_throw_from_void_global | Caller passes invalid args into func#1 ('throw_11') | involved: throw_11 | 3 |
| ref | st__preempt_lock.bpf.o | preempt_global_subprog_test | use static function instead | all: preempt_global_subprog | 19 |
| ref | st__preempt_lock.bpf.o | preempt_global_sleepable_subprog_indirect | use static function instead | all: global_sleepable_kfunc_subprog;global_subprog;glob | 36 |
| ref | st__test_global_func11.bpf.o | global_func11 | Caller passes invalid args into func#1 ('foo') | involved: foo | 16 |
| ref | st__test_global_func12.bpf.o | global_func12 | R6 invalid mem access 'mem_or_null' | involved: foo | 18 |
| ref | st__test_global_func14.bpf.o | global_func14 | Caller passes invalid args into func#1 ('foo') | involved: foo | 7 |
| ref | st__test_global_func7.bpf.o | global_func7 | Caller passes invalid args into func#1 ('foo') | involved: foo | 5 |
| ref | st__test_spin_lock_fail.bpf.o | lock_global_subprog_call1 | use static function instead | all: global_subprog | 29 |
| ref | st__test_spin_lock_fail.bpf.o | lock_global_subprog_call2 | use static function instead | all: global_subprog | 48 |
| ref | st__test_spin_lock_fail.bpf.o | lock_global_sleepable_subprog_indirect | use static function instead | all: global_sleepable_kfunc_subprog;global_subprog_call | 35 |
| ref | st__verifier_arena.bpf.o | check_arena_arg_ret | Caller passes invalid args into func#2 ('check_arena_arg_glo | all: check_arena_arg_global;check_arena_arg_quals1;chec | 70 |
| ref | st__verifier_global_ptr_args.bpf.o | trusted_to_untrusted | Caller passes invalid args into func#1 ('subprog_untrusted') | involved: subprog_untrusted | 6 |
| ref | st__verifier_global_ptr_args.bpf.o | untrusted_to_trusted | Caller passes invalid args into func#1 ('subprog_untrusted2' | all: subprog_trusted_task_nullable;subprog_untrusted2 | 12 |
| ref | st__verifier_global_ptr_args.bpf.o | trusted_to_untrusted_mem | Caller passes invalid args into func#1 ('subprog_void_untrus | involved: subprog_void_untrusted | 6 |
| ref | st__verifier_global_subprogs.bpf.o | arg_tag_nullable_ptr_fail | R1 invalid mem access 'mem_or_null' | involved: subprog_nullable_ptr_bad | 8 |
| old | custom__b2b.v3.o | prog | Caller passes invalid args into func#1 ('call1') | all: call1;call2 | 18 |
| old | custom__b2b.v4.o | prog | Caller passes invalid args into func#1 ('call1') | all: call1;call2 | 17 |
| old | custom__test_asm.v3.o | prog | Caller passes invalid args into func#2 ('pk') | all: pk;pk_l;spill | 175 |
| old | custom__test_asm.v4.o | prog | Caller passes invalid args into func#2 ('pk') | all: pk;pk_l;spill | 153 |
| old | custom__b2b.c19v1.o | prog | Caller passes invalid args into func#1 ('call1') | all: call1;call2 | 18 |
| old | custom__test_asm.c19v1.o | prog | Caller passes invalid args into func#2 ('pk') | all: pk;pk_l;spill | 182 |
| old | custom__b2b.c17v1.o | prog | Caller passes invalid args into func#1 ('call1') | all: call1;call2 | 18 |
| old | custom__test_asm.c17v1.o | prog | Caller passes invalid args into func#2 ('pk') | all: pk;pk_l;spill | 182 |
| bpfix | github-cilium-cilium-35182.o | prog | Caller passes invalid args into func#1 ('mock_fib_lookup') | involved: mock_fib_lookup | 8 |
| bpfix | github-commit-cilium-8eb389403823.o | prog | Caller passes invalid args into func#1 ('mock_fib_lookup') | involved: mock_fib_lookup | 28 |
| bpfix | github-commit-cilium-caf84595d9cb.o | prog | Caller passes invalid args into func#1 ('mock_fib_lookup') | involved: mock_fib_lookup | 80 |
| bpfix | stackoverflow-75058008.o | syscall_enter_open | R1 invalid mem access 'mem_or_null' | involved: matchPrefix | 144 |

## 5. matrix_extra repaired programs, grouped by source program (configurations in which the flip repairs it)

| source object | program | baseline message | configurations repaired / rejected | after-flip instructions (range) |
|---|---|---|---|---|
| st__arena_htab.bpf.o | arena_htab_llvm | Caller passes invalid args into func#2 ('htab_init | - / c21-Oz | - |
| st__arena_htab_asm.bpf.o | arena_htab_asm | Caller passes invalid args into func#2 ('htab_init | - / c21-Oz,gcc-O1,gcc-O2,gcc-Os | - |
| st__cgroup_tcp_skb.bpf.o | client_egress | R3 type=mem_or_null expected=fp, pkt, pkt_meta, ma | c21-Os,c21-Oz,gcc-O1,gcc-O2,gcc-Os / - | 106-117 |
| st__cgroup_tcp_skb.bpf.o | client_egress_srv | R3 type=mem_or_null expected=fp, pkt, pkt_meta, ma | c21-Os,c21-Oz,gcc-O1,gcc-O2,gcc-Os / - | 109-131 |
| st__cgroup_tcp_skb.bpf.o | client_ingress | R3 type=mem_or_null expected=fp, pkt, pkt_meta, ma | c21-Os,c21-Oz,gcc-O1,gcc-O2,gcc-Os / - | 110-131 |
| st__cgroup_tcp_skb.bpf.o | client_ingress_srv | R3 type=mem_or_null expected=fp, pkt, pkt_meta, ma | c21-Os,c21-Oz,gcc-O1,gcc-O2,gcc-Os / - | 106-116 |
| st__cgroup_tcp_skb.bpf.o | server_egress | R3 type=mem_or_null expected=fp, pkt, pkt_meta, ma | c21-Os,c21-Oz,gcc-O1,gcc-O2,gcc-Os / - | 109-131 |
| st__cgroup_tcp_skb.bpf.o | server_egress_srv | R3 type=mem_or_null expected=fp, pkt, pkt_meta, ma | c21-Os,c21-Oz,gcc-O1,gcc-O2,gcc-Os / - | 106-116 |
| st__cgroup_tcp_skb.bpf.o | server_ingress | R3 type=mem_or_null expected=fp, pkt, pkt_meta, ma | c21-Os,c21-Oz,gcc-O1,gcc-O2,gcc-Os / - | 121-137 |
| st__cgroup_tcp_skb.bpf.o | server_ingress_srv | R3 type=mem_or_null expected=fp, pkt, pkt_meta, ma | c21-Os,c21-Oz,gcc-O1,gcc-O2,gcc-Os / - | 130-152 |
| st__connect_force_port4.bpf.o | getpeername4 | Caller passes invalid args into func#1 ('get_set_s | c21-Os,gcc-O1,gcc-O2,gcc-Os / - | 50-52 |
| st__connect_force_port4.bpf.o | getsockname4 | Caller passes invalid args into func#1 ('get_set_s | c21-Os,gcc-O1,gcc-O2,gcc-Os / - | 41-42 |
| st__connect_force_port6.bpf.o | getpeername6 | Caller passes invalid args into func#1 ('get_set_s | c21-Os,gcc-O1,gcc-O2,gcc-Os / - | 56-57 |
| st__connect_force_port6.bpf.o | getsockname6 | Caller passes invalid args into func#1 ('get_set_s | c21-Os,gcc-O1,gcc-O2,gcc-Os / - | 42-46 |
| st__recvmsg4_prog.bpf.o | recvmsg4_prog | Caller passes invalid args into func#1 ('get_set_s | c21-Os,gcc-O1,gcc-O2,gcc-Os / - | 48-51 |
| st__recvmsg6_prog.bpf.o | recvmsg6_prog | Caller passes invalid args into func#1 ('get_set_s | c21-Os,gcc-O1,gcc-O2,gcc-Os / - | 50-54 |
| st__sendmsg4_prog.bpf.o | sendmsg_v4_prog | Caller passes invalid args into func#1 ('get_set_s | c21-Os,gcc-O1,gcc-O2,gcc-Os / - | 60-75 |
| st__sendmsg6_prog.bpf.o | sendmsg_v6_prog | Caller passes invalid args into func#1 ('get_set_s | c21-Os,gcc-O1,gcc-O2,gcc-Os / - | 58-61 |
| st__tailcall_bpf2bpf3.bpf.o | classifier_0 | at the time of BPF_LD_ABS|IND R6 != pointer to skb | - / gcc-O2,gcc-Os | - |
| st__test_global_func_ctx_args.bpf.o | arg_tag_ctx_perf | Caller passes invalid args into func#2 ('kprobe_ty | gcc-Os / - | 41-41 |
| st__test_global_func_ctx_args.bpf.o | arg_tag_ctx_raw_tp | Caller passes invalid args into func#2 ('kprobe_ty | gcc-Os / - | 41-41 |
| st__test_global_func_ctx_args.bpf.o | perf_event_ctx | Caller passes invalid args into func#2 ('kprobe_ty | gcc-Os / - | 11-11 |
| st__test_global_func_ctx_args.bpf.o | raw_tp_ctx | Caller passes invalid args into func#2 ('kprobe_ty | gcc-Os / - | 11-11 |
| st__test_global_func_ctx_args.bpf.o | raw_tp_writable_ctx | Caller passes invalid args into func#2 ('kprobe_ty | gcc-Os / - | 11-11 |
| st__verifier_global_subprogs.bpf.o | arg_tag_dynptr | arg#0 expected pointer to stack or const struct bp | gcc-O2,gcc-Os / - | 32-33 |

## 6. BPFix fixtures: is the label a program bug?

Of the 235 BPFix fixtures, 25 have subprograms; 4 are rejected at/inside a global function. A real bug should stay rejected after the flip.

| fixture | label | BPFix fix type | 6.12 message with global linkage | after flip | reading |
|---|---|---|---|---|---|
| github-cilium-cilium-35182 | environment_or_configuration | change_signature | Caller passes invalid args into func#1 ('mock_fib_lookup') | LOADS 8 | `void *` parameter (`arg#0 reference type('UNKNOWN ') size cannot be determined: `): illegal for a global function on 6.x; not a safety defect, loads as static |
| github-commit-cilium-8eb389403823 | source_bug | type_signature | Caller passes invalid args into func#1 ('mock_fib_lookup') | LOADS 28 | `void *` parameter (`arg#0 reference type('UNKNOWN ') size cannot be determined: `): illegal for a global function on 6.x; not a safety defect, loads as static |
| github-commit-cilium-caf84595d9cb | lowering_artifact | preserve_ctx_argument | Caller passes invalid args into func#1 ('mock_fib_lookup') | LOADS 80 | ctx parameter whose type is not the program's ctx type (`arg#0 expects pointer to ctx`): a global-function rule; loads as static |
| stackoverflow-75058008 | source_bug | null_check | R1 invalid mem access 'mem_or_null' | LOADS 144 | callee dereferences a pointer parameter without a NULL check; as a global function the parameter is 'maybe NULL'; as static the verifier sees that every call site passes a non-NULL pointer: the defect is latent (it would bite another caller), not triggered by this program |

Label counts of the BPFix fixtures with a global-located rejection: {'environment_or_configuration': 1, 'source_bug': 2, 'lowering_artifact': 1}.

## 7. Original evaluation programs: `custom__b2b`, `custom__test_asm`, `custom__mem3_nop`

`custom__b2b` and `custom__test_asm` (the 'void global functions' of the original evaluation programs) load only when every global function is made static (one at a time is not enough: a second global function is still refused); `custom__mem3_nop` stays rejected after the flip (`R1 !read_ok`: R1 is read at the call without being initialised, which the global check had reported as `R1 is not a scalar`; a defect independent of linkage, not analysed further).

| object | baseline | involved function -> static | all global -> static |
|---|---|---|---|
| custom__b2b.v3.o | Caller passes invalid args into func#1 ('call1') | call1: rej: Caller passes invalid args into func#2 ('call | LOADS 18 |
| custom__b2b.v4.o | Caller passes invalid args into func#1 ('call1') | call1: rej: Caller passes invalid args into func#2 ('call | LOADS 17 |
| custom__mem3_nop.v3.o | Caller passes invalid args into func#1 ('call') | call: rej: R1 !read_ok |  |
| custom__test_asm.v3.o | Caller passes invalid args into func#2 ('pk') | pk: rej: Caller passes invalid args into func#3 ('pk_l | LOADS 175 |
| custom__test_asm.v4.o | Caller passes invalid args into func#2 ('pk') | pk: rej: Caller passes invalid args into func#3 ('pk_l | LOADS 153 |
| custom__b2b.c19v1.o | Caller passes invalid args into func#1 ('call1') | call1: rej: Caller passes invalid args into func#2 ('call | LOADS 18 |
| custom__mem3_nop.c19v1.o | Caller passes invalid args into func#1 ('call') | call: rej: R1 !read_ok |  |
| custom__test_asm.c19v1.o | Caller passes invalid args into func#2 ('pk') | pk: rej: Caller passes invalid args into func#3 ('pk_l | LOADS 182 |
| custom__b2b.c17v1.o | Caller passes invalid args into func#1 ('call1') | call1: rej: Caller passes invalid args into func#2 ('call | LOADS 18 |
| custom__mem3_nop.c17v1.o | Caller passes invalid args into func#1 ('call') | call: rej: R1 !read_ok |  |
| custom__test_asm.c17v1.o | Caller passes invalid args into func#2 ('pk') | pk: rej: Caller passes invalid args into func#3 ('pk_l | LOADS 182 |
