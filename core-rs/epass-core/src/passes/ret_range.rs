//! `ret_range` (Instrument): the value the program returns lies in the range its program type and
//! expected attach type allow.
//!
//! The ranges are those of the verifier's `check_return_code` (Linux 6.12.120), a fixed fact of the
//! program type and attach type, which the host supplies (`Facts::prog_type`, `Facts::attach_type`):
//!
//! | program type | attach type | range |
//! |---|---|---|
//! | cgroup_sock_addr | `*_recvmsg`, `*_getpeername`, `*_getsockname` | [1, 1] |
//! | cgroup_sock_addr | `inet4_bind`, `inet6_bind` | [0, 3] |
//! | cgroup_sock_addr | others | [0, 1] |
//! | cgroup_skb | `inet_egress` | [0, 3] |
//! | cgroup_skb | others | [0, 1] |
//! | cgroup_sock, sock_ops, cgroup_device, cgroup_sysctl, cgroup_sockopt, sk_lookup, netfilter | any | [0, 1] |
//! | tracing | `fentry`, `fexit` | [0, 0] |
//! | tracing | `iter` | [0, 1] |
//! | kprobe | `kprobe_session` | [0, 1] |
//! | lsm | `lsm_cgroup` | [0, 1] (the verifier: [1, 1] on a hook returning void) |
//!
//! Without the attach type, the union over the attach types of the program type is used (cgroup_sock_addr,
//! cgroup_skb: [0, 3]; tracing, kprobe: nothing), so a check never stops a program the verifier accepts.
//! Not covered: lsm programs other than `lsm_cgroup` (the range depends on the hook's BTF, which the
//! facts do not carry), struct_ops, raw tracepoints with a BTF id, exception callbacks and asynchronous
//! (timer) callbacks; every function except the main one (the verifier checks only the main function's
//! exit and those callbacks).
//!
//! Each `ret` of the main function gets `if r0 s< min: throw; if r0 s> max: throw` (64-bit signed, as
//! `retval_range_within`). The lowered `throw` returns `throw_ret`, which must itself lie in the range.
//! A `ret undef` (a function that returns no value: r0 is never set before the exit) gets no check.
//!
//! **Two forms.** *Cooperative* (default): the plain compare. The verifier accepts a program only after
//! proving this very range for r0 at every exit, so it knows the outcome of each check and removes it at
//! load time: the check costs nothing and protects against nothing the verifier got wrong.
//! *Independent* (`indep=1|xor|rand`): the program returns a copy of the value that the verifier has been
//! made to forget (the `forget` pass's idioms), and the checks are on that copy, so they always execute
//! and the verifier's acceptance of the exit rests on them; the verifier explores the throw path, so
//! `throw_ret` must be in the range. Explicit bounds (`min=`, `max=`, signed) enforce a range the
//! verifier does not (e.g. the XDP actions `max=4`); they replace the facts' range, and such checks stay
//! in either form. `type=<n>` and `attach=<n>` supply the program type and attach type when the host does
//! not.
//!
//! Options (`,`-separated): `min=<i64>`, `max=<i64>`, `type=<n>`, `attach=<n>`, `indep[=1|xor|rand]`.

use crate::error::{Error, Result};
use crate::analysis::{Cfg, Magnitude, UpperZero};
use crate::ir::func::At;
use crate::ir::{Cond, Function, InsnId, Op, Value, Width};
use crate::mem::FVec;
use crate::passes::rt_guard::{kv_items, parse_i64_pattern, parse_indep, Forgetter, Guards, Indep};
use crate::passes::util::parse_u64;
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "ret_range",
    phase: Phase::Instrument,
    after: &[],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: |a| parse(a).map(|_| ()),
    run,
};

#[derive(Clone, Copy, Debug, Default)]
struct Opts {
    min: Option<i64>,
    max: Option<i64>,
    ptype: Option<u32>,
    attach: Option<u32>,
    indep: Option<Indep>,
}

fn parse(arg: Option<&str>) -> Result<Opts> {
    let bad = || Error::invalid_input("ret_range: bad option");
    let mut o = Opts::default();
    let num32 = |v: Option<&str>| v.and_then(parse_u64).and_then(|n| u32::try_from(n).ok()).ok_or_else(bad);
    for (k, v) in kv_items(arg) {
        match (k, v) {
            ("min", Some(s)) => o.min = Some(parse_i64_pattern(s).ok_or_else(bad)? as i64),
            ("max", Some(s)) => o.max = Some(parse_i64_pattern(s).ok_or_else(bad)? as i64),
            ("type", v) => o.ptype = Some(num32(v)?),
            ("attach", v) => o.attach = Some(num32(v)?),
            ("indep", v) => o.indep = parse_indep(v.or(Some("1"))).ok_or_else(bad)?,
            _ => return Err(bad()),
        }
    }
    if let (Some(a), Some(b)) = (o.min, o.max) {
        if a > b {
            return Err(Error::invalid_input("ret_range: min > max"));
        }
    }
    Ok(o)
}

// enum bpf_prog_type (uapi, stable)
const KPROBE: u32 = 2;
const CGROUP_SKB: u32 = 8;
const CGROUP_SOCK: u32 = 9;
const SOCK_OPS: u32 = 13;
const CGROUP_DEVICE: u32 = 15;
const CGROUP_SOCK_ADDR: u32 = 18;
const CGROUP_SYSCTL: u32 = 23;
const CGROUP_SOCKOPT: u32 = 25;
const TRACING: u32 = 26;
const LSM: u32 = 29;
const SK_LOOKUP: u32 = 30;
const NETFILTER: u32 = 32;

// enum bpf_attach_type (uapi, stable; values of Linux 6.12.120)
const CGROUP_INET_EGRESS: u32 = 1;
const CGROUP_INET4_BIND: u32 = 8;
const CGROUP_INET6_BIND: u32 = 9;
const CGROUP_UDP4_RECVMSG: u32 = 19;
const CGROUP_UDP6_RECVMSG: u32 = 20;
const TRACE_FENTRY: u32 = 24;
const TRACE_FEXIT: u32 = 25;
const TRACE_ITER: u32 = 28;
const CGROUP_INET4_GETPEERNAME: u32 = 29;
const CGROUP_INET6_GETPEERNAME: u32 = 30;
const CGROUP_INET4_GETSOCKNAME: u32 = 31;
const CGROUP_INET6_GETSOCKNAME: u32 = 32;
const LSM_CGROUP: u32 = 43;
const CGROUP_UNIX_RECVMSG: u32 = 51;
const CGROUP_UNIX_GETPEERNAME: u32 = 52;
const CGROUP_UNIX_GETSOCKNAME: u32 = 53;
const TRACE_KPROBE_SESSION: u32 = 56;

/// The return range `check_return_code` enforces for this program type and attach type (`None`: any
/// value, or not known). An unknown attach type gives the union over the attach types.
fn range(ptype: u32, attach: Option<u32>) -> Option<(i64, i64)> {
    match ptype {
        CGROUP_SOCK_ADDR => match attach {
            Some(
                CGROUP_UDP4_RECVMSG | CGROUP_UDP6_RECVMSG | CGROUP_UNIX_RECVMSG | CGROUP_INET4_GETPEERNAME | CGROUP_INET6_GETPEERNAME
                | CGROUP_UNIX_GETPEERNAME | CGROUP_INET4_GETSOCKNAME | CGROUP_INET6_GETSOCKNAME | CGROUP_UNIX_GETSOCKNAME,
            ) => Some((1, 1)),
            Some(CGROUP_INET4_BIND | CGROUP_INET6_BIND) | None => Some((0, 3)),
            Some(_) => Some((0, 1)),
        },
        CGROUP_SKB => match attach {
            Some(CGROUP_INET_EGRESS) | None => Some((0, 3)),
            Some(_) => Some((0, 1)),
        },
        CGROUP_SOCK | SOCK_OPS | CGROUP_DEVICE | CGROUP_SYSCTL | CGROUP_SOCKOPT | SK_LOOKUP | NETFILTER => Some((0, 1)),
        TRACING => match attach {
            Some(TRACE_FENTRY | TRACE_FEXIT) => Some((0, 0)),
            Some(TRACE_ITER) => Some((0, 1)),
            _ => None,
        },
        KPROBE => match attach {
            Some(TRACE_KPROBE_SESSION) => Some((0, 1)),
            _ => None,
        },
        LSM => match attach {
            Some(LSM_CGROUP) => Some((0, 1)),
            _ => None,
        },
        _ => None,
    }
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    let o = parse(arg)?;
    if f.is_sub() {
        return Ok(());
    }
    let ptype = o.ptype.or_else(|| cx.facts.prog_type());
    let attach = o.attach.or_else(|| cx.facts.attach_type());
    let facts = ptype.and_then(|t| range(t, attach));
    let (lo, hi) = match (o.min, o.max) {
        (None, None) => match facts {
            Some((a, b)) => (Some(a), Some(b)),
            None => {
                crate::ctx_log!(cx.ctx, crate::Level::Info, "ret_range: no range for program type {:?} attach type {:?}\n", ptype, attach);
                return Ok(());
            }
        },
        (a, b) => (a, b),
    };
    let tr = i64::from(cx.opts.throw_ret);
    if lo.is_some_and(|l| tr < l) || hi.is_some_and(|h| tr > h) {
        crate::ctx_log!(
            cx.ctx,
            crate::Level::Warn,
            "ret_range: throw_ret {} is outside [{:?}, {:?}]: a check the verifier cannot decide makes it reject the program\n",
            tr,
            lo,
            hi
        );
    }
    let mut rets: FVec<'h, InsnId> = FVec::new(f.heap());
    for b in f.blocks() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            if matches!(f.op(i)?, Op::Ret) {
                rets.push(i)?;
            }
        }
    }
    let facts_for_bits = if o.indep.is_some() {
        let cfg = Cfg::compute(f, cx.ctx)?;
        Some((UpperZero::compute(f, &cfg, cx.ctx)?, Magnitude::compute(f, &cfg, cx.ctx)?))
    } else {
        None
    };
    let mut forg = o.indep.map(Forgetter::new);
    let mut g = Guards::new(f)?;
    let mut discharged = 0u32;
    for &r0 in rets.iter() {
        cx.ctx.tick()?;
        let mut r = r0;
        let v = f.operand(r, 0)?;
        if matches!(v, Value::Undef) {
            // No value to check (and an `undef` compare operand is not valid IR).
            continue;
        }
        let origin = f.insn(r)?.origin;
        let needed = |cond: Cond, k: i64| match v {
            Value::Const(c) => !((cond == Cond::Slt && c as i64 >= k) || (cond == Cond::Sgt && c as i64 <= k)),
            _ => true,
        };
        let todo = [(lo, Cond::Slt), (hi, Cond::Sgt)];
        let n = todo.iter().filter(|(b, c)| b.is_some_and(|k| needed(*c, k))).count();
        discharged += todo.iter().filter(|(b, c)| b.is_some_and(|k| !needed(*c, k))).count() as u32;
        if n == 0 {
            continue;
        }
        // independent: the program returns a copy the verifier has forgotten, checked here
        let subj = match forg.as_mut() {
            Some(fg) => {
                let nb = match &facts_for_bits {
                    Some((u, m)) if u.of(v) => m.bits(v).min(32),
                    Some((_, m)) => m.bits(v),
                    None => 64,
                };
                let c = fg.copy(f, At::Before(r), v, nb, origin)?;
                f.set_operand(r, 0, c)?;
                c
            }
            None => v,
        };
        for (bound, cond) in todo {
            let Some(k) = bound.filter(|&k| needed(cond, k)) else { continue };
            r = g.guard(f, r, origin, cond, Width::W64, subj, Value::Const(k as u64))?;
        }
    }
    let form = if o.indep.is_some() { "independent" } else { "cooperative" };
    crate::ctx_log!(cx.ctx, crate::Level::Info, "ret_range: [{:?}, {:?}]: {} checks ({}), {} discharged\n", lo, hi, g.inserted, form, discharged);
    Ok(())
}
