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
use epass_core::facts::{Facts, KfuncId, KfuncRole, RetClass, Sig};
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

    /// The name of type `id`.
    fn name(&self, id: u32) -> Option<String> {
        // SAFETY: as in `get`.
        let t = unsafe { sys::btf__type_by_id(self.as_ptr(), id).as_ref() }?;
        // SAFETY: libbpf returns NULL or a NUL-terminated string inside the BTF object.
        let n = unsafe { sys::btf__name_by_offset(self.as_ptr(), t.name_off) };
        if n.is_null() {
            return None;
        }
        // SAFETY: checked non-NULL above; the string lives as long as the BTF object.
        Some(unsafe { std::ffi::CStr::from_ptr(n) }.to_string_lossy().into_owned())
    }

    /// The id of the `FUNC` named `name`.
    fn func_by_name(&self, name: &str) -> Option<u32> {
        let c = std::ffi::CString::new(name).ok()?;
        // SAFETY: `self` owns a valid BTF object; `c` is NUL-terminated.
        let id = unsafe { sys::btf__find_by_name_kind(self.as_ptr(), c.as_ptr(), sys::BTF_KIND_FUNC) };
        u32::try_from(id).ok().filter(|&i| i > 0)
    }

    /// The type of the first parameter of `FUNC` `id` with modifiers and typedefs skipped, then the same for what
    /// it points to: the name of the struct a `struct S *` first parameter points to.
    fn first_arg_struct(&self, id: u32) -> Option<String> {
        let (_, _, proto) = self.get(id)?;
        let (kind, vlen, _) = self.get(proto)?;
        if kind != sys::BTF_KIND_FUNC_PROTO || vlen < 1 {
            return None;
        }
        // SAFETY: `proto` is a FUNC_PROTO with `vlen` >= 1 parameters, which follow its `btf_type` in memory.
        let p0 = unsafe { sys::btf__type_by_id(self.as_ptr(), proto).add(1).cast::<sys::btf_param>().as_ref() }?;
        let strip = |mut t: u32| -> Option<u32> {
            for _ in 0..64 {
                let (k, _, next) = self.get(t)?;
                if !matches!(k, sys::BTF_KIND_CONST | sys::BTF_KIND_VOLATILE | sys::BTF_KIND_RESTRICT | sys::BTF_KIND_TYPE_TAG | sys::BTF_KIND_TYPEDEF) {
                    return Some(t);
                }
                t = next;
            }
            None
        };
        let ptr = strip(p0.type_)?;
        let (k, _, target) = self.get(ptr)?;
        if k != sys::BTF_KIND_PTR {
            return None;
        }
        let s = strip(target)?;
        if self.get(s)?.0 != sys::BTF_KIND_STRUCT {
            return None;
        }
        self.name(s)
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

/// The role of the kfunc whose `FUNC` has `id` in `btf`, from its name, as the libbpf hook computes it
/// (`epass_hook_kfunc_role`): `bpf_iter_<type>_{new,next,destroy}` with a `struct bpf_iter_<type> *` first
/// parameter (the kernel enforces these names for its iterator kfuncs), the `_new` paired with the `_destroy` of
/// the same BTF; `bpf_rcu_read_lock`/`_unlock` and `bpf_preempt_disable`/`_enable` as sections. `KF_ACQUIRE` and
/// `KF_RELEASE` are not in BTF: such kfuncs are plain. `None` when unknown (no such `FUNC`, or a `_new` without
/// its `_destroy`).
pub fn kfunc_role(btf: &Btf, id: u32, fd_idx: i16) -> Option<Option<KfuncRole>> {
    let (kind, _, _) = btf.get(id)?;
    if kind != sys::BTF_KIND_FUNC {
        return None;
    }
    let name = btf.name(id)?;
    let partner = |n: &str| btf.func_by_name(n).map(|p| KfuncId { btf_id: p as i32, fd_idx });
    if let Some(rest) = name.strip_prefix("bpf_iter_") {
        let Some(cut) = name.rfind('_').filter(|&c| c > "bpf_iter".len() && !rest.is_empty()) else { return Some(None) };
        let (base, sfx) = name.split_at(cut);
        if btf.first_arg_struct(id).as_deref() != Some(base) {
            return Some(None);
        }
        return match sfx {
            "_new" => partner(&format!("{base}_destroy")).map(|d| Some(KfuncRole::IterNew { destroy: d })),
            "_next" => Some(Some(KfuncRole::IterNext)),
            "_destroy" => Some(Some(KfuncRole::IterDestroy)),
            _ => Some(None),
        };
    }
    if fd_idx != 0 {
        return Some(None);
    }
    match name.as_str() {
        "bpf_rcu_read_lock" => partner("bpf_rcu_read_unlock").map(|e| Some(KfuncRole::SectionBegin { end: e })),
        "bpf_preempt_disable" => partner("bpf_preempt_enable").map(|e| Some(KfuncRole::SectionBegin { end: e })),
        "bpf_rcu_read_unlock" | "bpf_preempt_enable" => Some(Some(KfuncRole::SectionEnd)),
        _ => Some(None),
    }
}

/// The facts the drivers compile a relocated program with: those of the libbpf hook (the built-in helper table,
/// calls of unknown signature allowed, the full ISA) and the prototypes of the program's vmlinux kfunc calls.
#[derive(Clone, Debug, Default)]
pub struct KernelFacts {
    /// `((imm, off), signature)` of every kfunc call with a known prototype.
    kfuncs: Vec<((i32, i16), Sig)>,
    /// `((imm, off), role)` of every kfunc call whose role is known.
    roles: Vec<((i32, i16), Option<KfuncRole>)>,
    /// Program type and expected attach type, when the driver knows them.
    pub prog: Option<(u32, u32)>,
    /// `(fd, value_size)` of the object's maps (`pointer_check(map)`).
    maps: Vec<(u32, u32)>,
}

impl KernelFacts {
    /// The prototypes of the kfunc calls of `insns` (relocated by libbpf) whose `off` is 0, from `vmlinux`.
    /// A call into a module BTF, or any call when `vmlinux` is `None`, stays unknown.
    pub fn of_program(insns: &[BpfInsn], vmlinux: Option<&Btf>) -> KernelFacts {
        let mut kfuncs: Vec<((i32, i16), Sig)> = Vec::new();
        let mut roles: Vec<((i32, i16), Option<KfuncRole>)> = Vec::new();
        let Some(btf) = vmlinux else {
            return KernelFacts { kfuncs, roles, prog: None, maps: Vec::new() };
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
            if let Some(r) = kfunc_role(btf, i.imm as u32, i.off) {
                roles.push(((i.imm, i.off), r));
            }
        }
        KernelFacts { kfuncs, roles, prog: None, maps: Vec::new() }
    }

    /// Tell ePass the value size of the map with descriptor `fd` (the relocated `ld_imm64` immediate).
    pub fn add_map(&mut self, fd: u32, value_size: u32) {
        self.maps.push((fd, value_size));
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

    fn kfunc_role(&self, btf_id: i32, fd_idx: i16) -> Option<Option<KfuncRole>> {
        self.roles.iter().find(|(k, _)| *k == (btf_id, fd_idx)).map(|(_, r)| *r)
    }

    fn allow_unknown_calls(&self) -> bool {
        true
    }

    fn prog_type(&self) -> Option<u32> {
        self.prog.map(|p| p.0)
    }

    fn attach_type(&self) -> Option<u32> {
        self.prog.map(|p| p.1)
    }

    fn map_value_size(&self, imm: u32) -> Option<u32> {
        self.maps.iter().find(|m| m.0 == imm).map(|m| m.1)
    }
}
