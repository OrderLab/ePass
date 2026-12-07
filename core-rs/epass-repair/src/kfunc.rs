//! Kernel facts for the drivers: the prototype of every kfunc a relocated program calls, read from the BTF the
//! call was resolved against, exactly as the libbpf hook gives them to ePass (`epass_hook_kfunc`).
//!
//! libbpf relocates a kfunc call to `imm` = the BTF id of the kernel's `FUNC` and `off` = 0 for vmlinux or the
//! index of a module's BTF in the `fd_array` it passes at load. The verifier checks the call against that
//! prototype: every parameter is an argument register it requires (at most five), a kfunc declared `void` leaves
//! r0 not initialised, and a pointer return is a pointer. Without the prototype ePass has to assume that the call
//! may read any of r1..r5 and returns a scalar; it then refuses a subprogram that may forward an incoming
//! argument register to the call, and its output differs from the hook's.
//!
//! [`kfunc_sig`] maps a `FUNC` of any BTF to a signature; [`KernelFacts::of_program`] picks the BTF for each call.
//! Only vmlinux calls (`off` = 0) are mapped: a module's index in libbpf's `fd_array` is private to the object, so
//! a module kfunc stays unknown (the drivers also pass no `fd_array`, so the kernel refuses such a program anyway).

use std::ptr::NonNull;

use epass_core::bpf::{self, BpfInsn};
use epass_core::facts::{Facts, RetClass, Sig};
use libbpf_sys as sys;

/// An owned libbpf BTF object.
#[derive(Debug)]
pub struct Btf(NonNull<sys::btf>);

impl Btf {
    /// The running kernel's BTF: the one libbpf resolves a vmlinux kfunc against and the kernel checks the call
    /// against (`btf__load_vmlinux_btf`, `/sys/kernel/btf/vmlinux`). `None` if it cannot be read.
    pub fn vmlinux() -> Option<Btf> {
        // SAFETY: libbpf C API; the result is NULL or a new BTF object that we own.
        unsafe { Btf::from_raw(sys::btf__load_vmlinux_btf()) }
    }

    /// Take ownership of a BTF object created by libbpf (`btf__new_empty`, `btf__parse`, ...); `None` for NULL or
    /// a libbpf error pointer.
    ///
    /// # Safety
    /// `p` is NULL, an error pointer, or a valid BTF object that nothing else frees.
    pub unsafe fn from_raw(p: *mut sys::btf) -> Option<Btf> {
        // SAFETY: the caller's contract; libbpf_get_error only inspects the pointer value.
        if unsafe { sys::libbpf_get_error(p.cast()) } != 0 {
            return None;
        }
        NonNull::new(p).map(Btf)
    }

    pub fn as_ptr(&self) -> *mut sys::btf {
        self.0.as_ptr()
    }

    /// Kind, `vlen` and `type` of type `id` (id 0 is `void`, kind 0).
    fn get(&self, id: u32) -> Option<(u32, u32, u32)> {
        // SAFETY: `self` owns a valid BTF object; libbpf returns NULL for an id it does not have.
        let t = unsafe { sys::btf__type_by_id(self.as_ptr(), id) };
        // SAFETY: a non-NULL result points into the BTF object, which outlives this call.
        let t = unsafe { t.as_ref() }?;
        // SAFETY: every member of the union is a `u32`.
        let ty = unsafe { t.__bindgen_anon_1.type_ };
        Some(((t.info >> 24) & 0x1f, t.info & 0xffff, ty))
    }
}

impl Drop for Btf {
    fn drop(&mut self) {
        // SAFETY: owned since `from_raw`, freed once.
        unsafe { sys::btf__free(self.as_ptr()) };
    }
}

/// The most argument registers a call can have.
const MAX_ARGS: u32 = 5;

/// The signature of the kfunc whose `FUNC` has `id` in `btf`, as the libbpf hook computes it: `nargs` and
/// `optional_from` are the number of parameters (more than five: unknown), a prototype returning `void` gives
/// [`RetClass::Void`], one returning a pointer (through `const`, `volatile`, `restrict`, type tags and typedefs)
/// [`RetClass::Ptr`], anything else [`RetClass::Scalar`]. `None` when `id` is not a `FUNC` with a prototype.
pub fn kfunc_sig(btf: &Btf, id: u32) -> Option<Sig> {
    let (kind, _, proto) = btf.get(id)?;
    if kind != sys::BTF_KIND_FUNC {
        return None;
    }
    let (kind, vlen, ret) = btf.get(proto)?;
    if kind != sys::BTF_KIND_FUNC_PROTO || vlen > MAX_ARGS {
        return None;
    }
    let ret = if ret == 0 {
        RetClass::Void
    } else {
        let mut r = btf.get(ret);
        // A chain of modifiers longer than the BTF has types is a cycle (not valid BTF): unknown.
        // SAFETY: `btf` owns a valid BTF object.
        let mut budget = unsafe { sys::btf__type_cnt(btf.as_ptr()) };
        while let Some((k, _, next)) = r {
            let skip = matches!(
                k,
                sys::BTF_KIND_CONST
                    | sys::BTF_KIND_VOLATILE
                    | sys::BTF_KIND_RESTRICT
                    | sys::BTF_KIND_TYPE_TAG
                    | sys::BTF_KIND_TYPEDEF
            );
            if !skip {
                break;
            }
            budget = budget.checked_sub(1)?;
            r = btf.get(next);
        }
        match r {
            Some((sys::BTF_KIND_PTR, _, _)) => RetClass::Ptr,
            _ => RetClass::Scalar,
        }
    };
    let n = vlen as u8;
    Some(Sig {
        nargs: n,
        optional_from: n,
        ret,
    })
}

/// The facts the drivers compile a relocated program with: those of the libbpf hook (the built-in helper table,
/// calls of unknown signature allowed, the full ISA) and the prototypes of the program's vmlinux kfunc calls.
#[derive(Clone, Debug, Default)]
pub struct KernelFacts {
    /// `((imm, off), signature)` of every kfunc call with a known prototype.
    kfuncs: Vec<((i32, i16), Sig)>,
}

impl KernelFacts {
    /// The prototypes of the kfunc calls of `insns` (relocated by libbpf) whose `off` is 0, from `vmlinux`.
    /// A call into a module BTF, or any call when `vmlinux` is `None`, stays unknown.
    pub fn of_program(insns: &[BpfInsn], vmlinux: Option<&Btf>) -> KernelFacts {
        let mut kfuncs: Vec<((i32, i16), Sig)> = Vec::new();
        let Some(btf) = vmlinux else {
            return KernelFacts { kfuncs };
        };
        let mut pc = 0usize;
        while let Some(&i) = insns.get(pc) {
            pc += if i.code == (bpf::class::LD | bpf::mode::IMM | bpf::size::DW) {
                2
            } else {
                1
            };
            if !is_kfunc_call(i) || i.off != 0 || kfuncs.iter().any(|(k, _)| *k == (i.imm, i.off)) {
                continue;
            }
            if let Some(s) = kfunc_sig(btf, i.imm as u32) {
                kfuncs.push(((i.imm, i.off), s));
            }
        }
        KernelFacts { kfuncs }
    }

    /// Whether `insns` calls a kfunc in the vmlinux BTF (whether [`KernelFacts::of_program`] needs that BTF).
    pub fn calls_vmlinux_kfunc(insns: &[BpfInsn]) -> bool {
        insns.iter().any(|&i| is_kfunc_call(i) && i.off == 0)
    }

    /// The `(imm, off)` pairs with a known prototype.
    pub fn known(&self) -> impl Iterator<Item = (i32, i16)> + '_ {
        self.kfuncs.iter().map(|(k, _)| *k)
    }
}

fn is_kfunc_call(i: BpfInsn) -> bool {
    i.code == (bpf::class::JMP | bpf::jmp::CALL) && i.src == bpf::call::KFUNC
}

impl Facts for KernelFacts {
    fn kfunc(&self, btf_id: i32, fd_idx: i16) -> Option<Sig> {
        self.kfuncs
            .iter()
            .find(|(k, _)| *k == (btf_id, fd_idx))
            .map(|(_, s)| *s)
    }

    fn allow_unknown_calls(&self) -> bool {
        true
    }
}
