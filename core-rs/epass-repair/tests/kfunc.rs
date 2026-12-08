//! The drivers compile a relocated program with the prototypes of its kfuncs, read from BTF as the libbpf hook
//! reads them (`epass_hook_kfunc`): without them ePass assumes that a kfunc may read any of r1..r5 and returns a
//! scalar, refuses a subprogram that leaves an incoming argument register untouched up to a kfunc call, and
//! compiles other programs differently from the hook. The BTF here is built in memory; on a kernel it is the
//! vmlinux BTF the call was resolved against.

use std::ffi::CString;

use epass_core::bpf::BpfInsn;
use epass_core::facts::{default_helper, DefaultFacts, Facts, Isa, RetClass, Sig};
use epass_repair::drive::compile;
use epass_repair::kfunc::{kfunc_sig, Btf, KernelFacts};
use epass_repair::tune::list_candidates;
use libbpf_sys as sys;

fn raw(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> BpfInsn {
    BpfInsn::new(code, dst, src, off, imm)
}

fn kcall(id: u32, off: i16) -> BpfInsn {
    raw(0x85, 0, 2, off, id as i32)
}

/// Type ids of [`kernel_btf`].
struct Ids {
    int: u32,
    /// `int f(void *, int)`
    two: u32,
    /// `void f(void *)`
    void1: u32,
    /// `void f(void)`
    void0: u32,
    /// `struct task *f(int)`
    ptr: u32,
    /// `const ptr_t f(int, int, int, int, int)`, `ptr_t` a typedef of a pointer
    ptr5: u32,
    /// `volatile __tag("x") cookie_t f(int)`, `cookie_t` a typedef of `unsigned long`
    scalar_typedef: u32,
    /// `enum state f(int)`
    enum_ret: u32,
    /// `int f(int, int, int, int, int, int)`
    six: u32,
    /// `const void f(int)`: `const` over `void` (the hook skips the modifier and finds no pointer)
    const_void: u32,
    /// the prototype of `two` (not a `FUNC`)
    proto: u32,
}

fn check(id: i32) -> u32 {
    assert!(id > 0, "libbpf: {id}");
    id as u32
}

/// A small kernel BTF.
fn kernel_btf() -> (Btf, Ids) {
    // SAFETY: a fresh BTF object owned by the returned `Btf`; every call below gets it and NUL-terminated names.
    unsafe {
        let b = Btf::from_raw(sys::btf__new_empty()).expect("btf");
        let p = b.as_ptr();
        let s = |x: &str| CString::new(x).unwrap();
        let int = check(sys::btf__add_int(
            p,
            s("int").as_ptr(),
            4,
            sys::BTF_INT_SIGNED as i32,
        ));
        let ulong = check(sys::btf__add_int(p, s("unsigned long").as_ptr(), 8, 0));
        let task = check(sys::btf__add_struct(p, s("task").as_ptr(), 16));
        let task_ptr = check(sys::btf__add_ptr(p, task as i32));
        let void_ptr = check(sys::btf__add_ptr(p, 0));
        let ptr_t = check(sys::btf__add_typedef(
            p,
            s("ptr_t").as_ptr(),
            task_ptr as i32,
        ));
        let const_ptr_t = check(sys::btf__add_const(p, ptr_t as i32));
        let cookie_t = check(sys::btf__add_typedef(
            p,
            s("cookie_t").as_ptr(),
            ulong as i32,
        ));
        let tagged = check(sys::btf__add_type_tag(p, s("x").as_ptr(), cookie_t as i32));
        let vol = check(sys::btf__add_volatile(p, tagged as i32));
        let state = check(sys::btf__add_enum(p, s("state").as_ptr(), 4));
        check_zero(sys::btf__add_enum_value(p, s("ON").as_ptr(), 1));
        let const_void = check(sys::btf__add_const(p, 0));
        let func = |name: &str, ret: u32, params: &[u32]| -> (u32, u32) {
            let proto = check(sys::btf__add_func_proto(p, ret as i32));
            for (k, &t) in params.iter().enumerate() {
                check_zero(sys::btf__add_func_param(
                    p,
                    s(&format!("a{k}")).as_ptr(),
                    t as i32,
                ));
            }
            (
                check(sys::btf__add_func(
                    p,
                    s(name).as_ptr(),
                    sys::BTF_FUNC_GLOBAL,
                    proto as i32,
                )),
                proto,
            )
        };
        let (two, proto) = func("two", int, &[void_ptr, int]);
        let ids = Ids {
            int,
            two,
            void1: func("void1", 0, &[void_ptr]).0,
            void0: func("void0", 0, &[]).0,
            ptr: func("ptr", task_ptr, &[int]).0,
            ptr5: func("ptr5", const_ptr_t, &[int; 5]).0,
            scalar_typedef: func("scalar_typedef", vol, &[int]).0,
            enum_ret: func("enum_ret", state, &[int]).0,
            six: func("six", int, &[int; 6]).0,
            const_void: func("const_void", const_void, &[int]).0,
            proto,
        };
        (b, ids)
    }
}

fn check_zero(rc: i32) {
    assert_eq!(rc, 0, "libbpf");
}

fn sig(nargs: u8, ret: RetClass) -> Option<Sig> {
    Some(Sig {
        nargs,
        optional_from: nargs,
        ret,
    })
}

#[test]
fn a_prototype_gives_the_signature_the_hook_gives() {
    let (b, k) = kernel_btf();
    assert_eq!(kfunc_sig(&b, k.two), sig(2, RetClass::Scalar));
    assert_eq!(kfunc_sig(&b, k.void1), sig(1, RetClass::Void));
    assert_eq!(kfunc_sig(&b, k.void0), sig(0, RetClass::Void));
    assert_eq!(kfunc_sig(&b, k.ptr), sig(1, RetClass::Ptr));
    assert_eq!(
        kfunc_sig(&b, k.ptr5),
        sig(5, RetClass::Ptr),
        "const and typedef over a pointer"
    );
    assert_eq!(
        kfunc_sig(&b, k.scalar_typedef),
        sig(1, RetClass::Scalar),
        "volatile, type tag, typedef over an integer"
    );
    assert_eq!(kfunc_sig(&b, k.enum_ret), sig(1, RetClass::Scalar));
    assert_eq!(
        kfunc_sig(&b, k.const_void),
        sig(1, RetClass::Scalar),
        "a modifier over void is not void for the hook"
    );
    // Unknown: more than five parameters, an id that is not a FUNC, void, an id the BTF does not have.
    assert_eq!(kfunc_sig(&b, k.six), None);
    assert_eq!(kfunc_sig(&b, k.proto), None);
    assert_eq!(kfunc_sig(&b, k.int), None);
    assert_eq!(kfunc_sig(&b, 0), None);
    assert_eq!(kfunc_sig(&b, 100_000), None);
    assert_eq!(kfunc_sig(&b, u32::MAX), None);
}

#[test]
fn only_calls_into_vmlinux_get_a_prototype() {
    let (b, k) = kernel_btf();
    let p = vec![
        kcall(k.two, 0),
        kcall(k.void1, 1), // a module BTF: libbpf's fd_array index, unknown here
        kcall(k.six, 0),
        raw(0x85, 0, 0, 0, k.ptr as i32), // a helper call with the same immediate
        raw(0x18, 1, 0, 0, 0),
        raw(0x00, 0, 0, 0, 0x85), // the second slot of an ld_imm64 is not an instruction
        kcall(k.ptr, 0),
        raw(0xb7, 0, 0, 0, 0),
        raw(0x95, 0, 0, 0, 0),
    ];
    assert!(KernelFacts::calls_vmlinux_kfunc(&p));
    let f = KernelFacts::of_program(&p, Some(&b));
    assert_eq!(f.kfunc(k.two as i32, 0), sig(2, RetClass::Scalar));
    assert_eq!(f.kfunc(k.ptr as i32, 0), sig(1, RetClass::Ptr));
    assert_eq!(f.kfunc(k.void1 as i32, 1), None);
    assert_eq!(f.kfunc(k.void1 as i32, 0), None, "not called from vmlinux");
    assert_eq!(f.kfunc(k.six as i32, 0), None);
    assert_eq!(f.known().count(), 2);
    // Everything else is what the hook passes: no helper callback, unknown calls allowed, no ISA limit.
    for id in [1, 6, 12, 93, 131, 211, 212] {
        assert_eq!(f.helper(id), default_helper(id));
    }
    assert!(f.allow_unknown_calls());
    assert_eq!(f.isa(), Isa::V4);
    // Without a kernel BTF every kfunc stays unknown.
    let none = KernelFacts::of_program(&p, None);
    assert_eq!(none.known().count(), 0);
    assert!(!KernelFacts::calls_vmlinux_kfunc(&p[1..2]));
}

/// main (0): r6 = r1; call sub; r0 = 0; exit
/// sub (4): call kfunc(r1); r0 = 0; exit          (the incoming r1 reaches the kfunc untouched)
fn forwards_an_argument(id: u32) -> Vec<BpfInsn> {
    vec![
        raw(0xbf, 6, 1, 0, 0),
        raw(0x85, 0, 1, 0, 2),
        raw(0xb7, 0, 0, 0, 0),
        raw(0x95, 0, 0, 0, 0),
        kcall(id, 0),
        raw(0xb7, 0, 0, 0, 0),
        raw(0x95, 0, 0, 0, 0),
    ]
}

#[test]
fn a_subprogram_that_forwards_an_argument_to_a_kfunc_compiles_with_its_prototype() {
    let (b, k) = kernel_btf();
    let p = forwards_an_argument(k.void1);
    let f = KernelFacts::of_program(&p, Some(&b));
    let e = compile(&p, &DefaultFacts::default(), "", "")
        .err()
        .expect("refused without the prototype");
    assert!(
        e.contains("an incoming argument register reaches a call of unknown signature"),
        "{e}"
    );
    let c = compile(&p, &f, "", "").unwrap_or_else(|e| panic!("with the prototype: {e}"));
    assert!(c.insns.contains(&kcall(k.void1, 0)), "{:?}", c.insns);
    // The search driver lists candidates through the same lifting.
    assert!(list_candidates(&p, &DefaultFacts::default(), "", "!phi").is_err());
    list_candidates(&p, &f, "", "!phi").unwrap_or_else(|e| panic!("candidates: {e}"));
    // A module kfunc stays unknown: the same refusal as before.
    let m: Vec<BpfInsn> = p
        .iter()
        .map(|&i| {
            if i == kcall(k.void1, 0) {
                kcall(k.void1, 1)
            } else {
                i
            }
        })
        .collect();
    let e = compile(&m, &KernelFacts::of_program(&m, Some(&b)), "", "")
        .err()
        .expect("module kfunc");
    assert!(
        e.contains("an incoming argument register reaches a call of unknown signature"),
        "{e}"
    );
}

#[test]
fn a_kfunc_reads_only_its_parameters() {
    // r1 = 1; r2 = 2; r3 = 3; call kfunc; r0 = 0; exit
    let (b, k) = kernel_btf();
    let mov = |r: u8| raw(0xb7, r, 0, 0, i32::from(r));
    let p = |id: u32| {
        vec![
            mov(1),
            mov(2),
            mov(3),
            kcall(id, 0),
            raw(0xb7, 0, 0, 0, 0),
            raw(0x95, 0, 0, 0, 0),
        ]
    };
    for (id, kept) in [(k.void1, vec![1]), (k.two, vec![1, 2]), (k.void0, vec![])] {
        let p = p(id);
        let f = KernelFacts::of_program(&p, Some(&b));
        let c = compile(&p, &f, "", "").unwrap();
        let set: Vec<u8> = c
            .insns
            .iter()
            .filter(|i| i.code == 0xb7 && i.dst != 0)
            .map(|i| i.dst)
            .collect();
        assert_eq!(set, kept, "kfunc {id}: {:?}", c.insns);
        // Without the prototype every register the program set may be an argument.
        let c = compile(&p, &DefaultFacts::default(), "", "").unwrap();
        let set: Vec<u8> = c
            .insns
            .iter()
            .filter(|i| i.code == 0xb7 && i.dst != 0)
            .map(|i| i.dst)
            .collect();
        assert_eq!(
            set,
            vec![1, 2, 3],
            "kfunc {id} without its prototype: {:?}",
            c.insns
        );
    }
}

/// Whether `i` reads r0 (`exit` not counted).
fn reads_r0(i: &BpfInsn) -> bool {
    let (class, op, x) = (i.code & 7, i.code & 0xf0, i.code & 8 != 0);
    match class {
        4 | 7 => (i.dst == 0 && op != 0xb0) || (x && i.src == 0),
        1 => i.src == 0,
        2 => i.dst == 0,
        3 => i.dst == 0 || i.src == 0,
        5 | 6 => !matches!(op, 0x00 | 0x80 | 0x90) && (i.dst == 0 || (x && i.src == 0)),
        _ => false,
    }
}

#[test]
fn r0_after_a_void_kfunc_is_not_read_at_a_shared_exit() {
    // A void struct_ops program: one path returns after a void kfunc with r0 not initialised, the other returns a
    // value saved in a callee-saved register (the shape that makes the allocator copy r0 at the shared `exit`).
    let (b, k) = kernel_btf();
    let p = vec![
        raw(0xbf, 6, 1, 0, 0), // 0: r6 = r1
        raw(0x79, 8, 6, 0, 0), // 1: r8 = *(u64 *)(r6 + 0)
        raw(0x85, 0, 0, 0, 5), // 2: call ktime_get_ns
        raw(0xbf, 7, 0, 0, 0), // 3: r7 = r0
        raw(0x55, 8, 0, 3, 0), // 4: if r8 != 0 goto 8
        raw(0xbf, 1, 6, 0, 0), // 5: r1 = r6
        kcall(k.void1, 0),     // 6: call void kfunc(r1)
        raw(0x05, 0, 0, 3, 0), // 7: goto 11
        raw(0x85, 0, 0, 0, 5), // 8: call ktime_get_ns
        raw(0xbf, 0, 7, 0, 0), // 9: r0 = r7
        raw(0x07, 0, 0, 0, 1), // 10: r0 += 1
        raw(0x95, 0, 0, 0, 0), // 11: exit
    ];
    let r0_reads_after_the_call = |c: &[BpfInsn]| -> Vec<BpfInsn> {
        let at = c
            .iter()
            .position(|&i| i == kcall(k.void1, 0))
            .expect("the call");
        c[at + 1..]
            .iter()
            .take_while(|i| i.code != 0x95)
            .copied()
            .filter(reads_r0)
            .collect()
    };
    let c = compile(&p, &KernelFacts::of_program(&p, Some(&b)), "", "").unwrap();
    assert_eq!(r0_reads_after_the_call(&c.insns), vec![], "{:?}", c.insns);
    // Without the prototype r0 is the kfunc's result, and the copy into the register of the exit phi reads it (the
    // verifier refuses that: `R0 !read_ok`).
    let c = compile(&p, &DefaultFacts::default(), "", "").unwrap();
    assert!(
        !r0_reads_after_the_call(&c.insns).is_empty(),
        "without the prototype {:?}",
        c.insns
    );
}

#[test]
fn iterator_and_section_kfuncs_get_the_roles_the_hook_gives() {
    use epass_core::facts::{KfuncId, KfuncRole};
    use epass_repair::kfunc::kfunc_role;
    // SAFETY: as in `kernel_btf`.
    let (b, f) = unsafe {
        let b = Btf::from_raw(sys::btf__new_empty()).expect("btf");
        let p = b.as_ptr();
        let s = |x: &str| CString::new(x).unwrap();
        let int = check(sys::btf__add_int(p, s("int").as_ptr(), 4, sys::BTF_INT_SIGNED as i32));
        let it = check(sys::btf__add_struct(p, s("bpf_iter_num").as_ptr(), 8));
        let it_ptr = check(sys::btf__add_ptr(p, it as i32));
        let other = check(sys::btf__add_struct(p, s("bpf_iter_task").as_ptr(), 8));
        let other_ptr = check(sys::btf__add_ptr(p, other as i32));
        let int_ptr = check(sys::btf__add_ptr(p, int as i32));
        let func = |name: &str, ret: u32, params: &[u32]| -> u32 {
            let proto = check(sys::btf__add_func_proto(p, ret as i32));
            for (k, &t) in params.iter().enumerate() {
                check_zero(sys::btf__add_func_param(p, s(&format!("a{k}")).as_ptr(), t as i32));
            }
            check(sys::btf__add_func(p, s(name).as_ptr(), sys::BTF_FUNC_GLOBAL, proto as i32))
        };
        let ids = [
            func("bpf_iter_num_new", int, &[it_ptr, int, int]),
            func("bpf_iter_num_next", int_ptr, &[it_ptr]),
            func("bpf_iter_num_destroy", 0, &[it_ptr]),
            func("bpf_iter_task_new", int, &[other_ptr]),
            func("bpf_iter_num_wrong_new", int, &[it_ptr]),
            func("bpf_rcu_read_lock", 0, &[]),
            func("bpf_rcu_read_unlock", 0, &[]),
            func("bpf_task_acquire", int_ptr, &[int_ptr]),
        ];
        (b, ids)
    };
    let id = |btf_id: u32| KfuncId { btf_id: btf_id as i32, fd_idx: 0 };
    assert_eq!(kfunc_role(&b, f[0], 0), Some(Some(KfuncRole::IterNew { destroy: id(f[2]) })));
    assert_eq!(kfunc_role(&b, f[1], 0), Some(Some(KfuncRole::IterNext)));
    assert_eq!(kfunc_role(&b, f[2], 0), Some(Some(KfuncRole::IterDestroy)));
    // a `_new` without a `_destroy` of its type: unknown
    assert_eq!(kfunc_role(&b, f[3], 0), None);
    // the first parameter is not `struct bpf_iter_num_wrong *`: not an iterator kfunc
    assert_eq!(kfunc_role(&b, f[4], 0), Some(None));
    assert_eq!(kfunc_role(&b, f[5], 0), Some(Some(KfuncRole::SectionBegin { end: id(f[6]) })));
    assert_eq!(kfunc_role(&b, f[6], 0), Some(Some(KfuncRole::SectionEnd)));
    // KF_ACQUIRE is not in BTF
    assert_eq!(kfunc_role(&b, f[7], 0), Some(None));
}
