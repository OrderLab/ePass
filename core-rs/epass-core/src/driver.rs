//! One-call compilation shared by the C ABI, `epasstool` and the kernel
//! glue: global options, the ISA target, policy decisions, and the
//! original-to-new instruction offset map.
//!
//! [`run`] returns what the loader should do: load the compiled program,
//! load the original bytecode (ePass skipped or failed open), or reject the
//! load (`Err`, fail closed).

use crate::bpf::{alu, class, jmp, mode, BpfInsn};
use crate::cg::{self, CgOptions};
use crate::ctx::Ctx;
use crate::error::{Error, ErrorKind, Result};
use crate::facts::{Facts, Isa};
use crate::ir::func::At;
use crate::ir::{Callee, Function, Op, SymKind};
use crate::lift;
use crate::log::Level;
use crate::mem::FVec;
use crate::subprog;
use crate::pm::{Disposition, Options, PassCx, Pipeline, Policy, MAX_OPTION_LEN};

/// Global options (gopt): `key[=value]` items separated by commas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gopt {
    /// `verbose=0..3`: error, warn, info, debug.
    pub level: Level,
    /// `isa=v1..v4`: code generation target (default: see [`target_isa`]).
    pub isa: Option<Isa>,
    /// `ra_colors=4..10`: registers given to the allocator (testing).
    pub ra_colors: u8,
    /// `throw_ret=N`: return value of a lowered `throw`.
    pub throw_ret: i32,
    /// `poison`: the lowered `throw` block starts with a load through the
    /// scalar 0, which the verifier rejects whenever the block is reachable
    /// (a certificate that a guard never fires).
    pub poison: bool,
    /// `check` / `nocheck`: run the post-allocation checker.
    pub check: bool,
    /// `verify_each`: validate the IR after every pass.
    pub verify_each: bool,
    /// `endian=little|big`: target byte order (default: the host's).
    pub big_endian: bool,
    /// `nosubprog`: refuse programs with subprograms (bpf-to-bpf calls,
    /// function references) instead of compiling them function by function.
    pub subprog: bool,
    /// `norefine`: do not store a range-checked reload of a spilled value
    /// back into its slot (`CgOptions::refine_spills`). For ablation runs.
    pub refine_spills: bool,
}

impl Default for Gopt {
    fn default() -> Self {
        Gopt {
            level: Level::Warn,
            isa: None,
            ra_colors: 10,
            throw_ret: 0,
            poison: false,
            check: cfg!(debug_assertions),
            verify_each: cfg!(debug_assertions),
            big_endian: cfg!(target_endian = "big"),
            subprog: true,
            refine_spills: true,
        }
    }
}

impl Gopt {
    pub fn parse(s: &str) -> Result<Gopt> {
        if s.len() > MAX_OPTION_LEN {
            return Err(Error::limit("gopt too long"));
        }
        let mut g = Gopt::default();
        for item in s.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            let (key, val) = match item.split_once('=') {
                Some((k, v)) => (k.trim(), Some(v.trim())),
                None => (item, None),
            };
            let num = |lo: i64, hi: i64| -> Result<i64> {
                let v = val.ok_or(Error::invalid_input("gopt option needs a value"))?;
                let n = parse_int(v).ok_or(Error::invalid_input("gopt value is not a number"))?;
                if n < lo || n > hi {
                    return Err(Error::invalid_input("gopt value out of range"));
                }
                Ok(n)
            };
            let flag = || match val {
                None => Ok(()),
                Some(_) => Err(Error::invalid_input("gopt flag takes no value")),
            };
            match key {
                "verbose" => {
                    g.level = match num(0, i64::MAX)? {
                        0 => Level::Error,
                        1 => Level::Warn,
                        2 => Level::Info,
                        _ => Level::Debug,
                    }
                }
                "isa" => {
                    g.isa = Some(match val {
                        Some("v1") => Isa::V1,
                        Some("v2") => Isa::V2,
                        Some("v3") => Isa::V3,
                        Some("v4") => Isa::V4,
                        _ => return Err(Error::invalid_input("isa must be v1, v2, v3 or v4")),
                    })
                }
                "ra_colors" => g.ra_colors = num(4, 10)? as u8,
                "throw_ret" => g.throw_ret = num(i32::MIN as i64, i32::MAX as i64)? as i32,
                "poison" => {
                    flag()?;
                    g.poison = true;
                }
                "check" => {
                    flag()?;
                    g.check = true;
                }
                "nocheck" => {
                    flag()?;
                    g.check = false;
                }
                "verify_each" => {
                    flag()?;
                    g.verify_each = true;
                }
                "nosubprog" => {
                    flag()?;
                    g.subprog = false;
                }
                "norefine" => {
                    flag()?;
                    g.refine_spills = false;
                }
                "endian" => {
                    g.big_endian = match val {
                        Some("little") => false,
                        Some("big") => true,
                        _ => return Err(Error::invalid_input("endian must be little or big")),
                    }
                }
                _ => return Err(Error::invalid_input("unknown gopt option")),
            }
        }
        Ok(g)
    }
}

/// Decimal or `0x` hexadecimal, optionally negative.
fn parse_int(s: &str) -> Option<i64> {
    let (neg, digits) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s),
    };
    let v = match digits.strip_prefix("0x") {
        Some(h) => i64::from_str_radix(h, 16).ok()?,
        None => digits.parse::<i64>().ok()?,
    };
    Some(if neg { -v } else { v })
}

/// The lowest ISA level covering every instruction of `prog`.
pub fn isa_of(prog: &[BpfInsn]) -> Isa {
    let mut isa = Isa::V1;
    for i in prog {
        let op = i.op();
        let need = match i.class() {
            class::ALU | class::ALU64 if (op == alu::DIV || op == alu::MOD) && i.off == 1 => Isa::V4,
            class::ALU | class::ALU64 if op == alu::MOV && i.off != 0 => Isa::V4,
            class::ALU64 if op == alu::END => Isa::V4,
            class::LDX if i.mode() == mode::MEMSX => Isa::V4,
            class::JMP32 if op == jmp::JA => Isa::V4,
            class::JMP32 => Isa::V3,
            class::JMP if matches!(op, jmp::JLT | jmp::JLE | jmp::JSLT | jmp::JSLE) => Isa::V2,
            _ => Isa::V1,
        };
        isa = isa.max(need);
    }
    isa
}

/// Code generation target: the gopt choice, else the input's own level
/// (bytecode) or the platform's (IR), never above the platform's.
pub fn target_isa(gopt: &Gopt, facts: &dyn Facts, input: &Input<'_>) -> Isa {
    let want = match (gopt.isa, input) {
        (Some(i), _) => i,
        (None, Input::Bytecode(p)) => isa_of(p),
        (None, Input::Ir(_)) => facts.isa(),
    };
    want.min(facts.isa())
}

/// What ePass compiles.
#[derive(Clone, Copy, Debug)]
pub enum Input<'a> {
    Bytecode(&'a [BpfInsn]),
    /// A binary IR blob ([`crate::bin`]).
    Ir(&'a [u8]),
}

/// One compilation request.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub input: Input<'a>,
    pub gopt: Gopt,
    /// Loader pass options (popt).
    pub popt: &'a str,
    /// The loader asked for ePass (relevant in `mode=optin`).
    pub requested: bool,
    /// Extra function boundaries (slots of the bytecode input) that only the
    /// loader knows from BTF `func_info`: a function nothing calls, such as
    /// an exception callback. Calls and function references already identify
    /// every other function. Empty if unknown.
    pub func_starts: &'a [u32],
}

/// A compiled program.
#[derive(Debug)]
pub struct Output<'h> {
    pub insns: FVec<'h, BpfInsn>,
    /// For bytecode input, `offsets[i]` is the output index that original
    /// instruction slot `i` maps to (removed instructions map to the next
    /// surviving one), and `offsets[n]` is the output length. Not monotonic
    /// in general: block layout may reorder code. Empty for IR input.
    pub offsets: FVec<'h, u32>,
    /// For bytecode input, `origins[j]` is the original instruction slot the
    /// output slot `j` was generated from (`u32::MAX` if unknown). Unlike
    /// `offsets` it is defined for inserted code (guards, spills): those carry
    /// the origin of the instruction they protect. Instructions that `forget`
    /// emits carry its tag instead (`passes::forget::TAG`). Empty for IR
    /// input.
    pub origins: FVec<'h, u32>,
    /// For bytecode input, the output slot where each function starts (one
    /// entry for a program without subprograms). Empty for IR input.
    pub starts: FVec<'h, u32>,
}

/// What the loader should do.
#[derive(Debug)]
pub enum Outcome<'h> {
    Compiled(Output<'h>),
    /// Load the original bytecode: ePass did not run (`None`) or failed
    /// open (the error, also written to the log).
    LoadOriginal(Option<Error>),
}

/// Run ePass on one program under `policy`. `Err` means reject the load.
pub fn run<'h>(ctx: &Ctx<'h>, facts: &dyn Facts, policy: &Policy<'_>, req: &Request<'_>) -> Result<Outcome<'h>> {
    let is_ir = matches!(req.input, Input::Ir(_));
    if is_ir && !policy.allow_ir {
        return Err(log_err(ctx, Error::new(ErrorKind::Denied, "policy forbids IR input")));
    }
    if !policy.should_run(req.requested) {
        if is_ir {
            return Err(log_err(ctx, Error::new(ErrorKind::Denied, "ePass is disabled by policy")));
        }
        return Ok(Outcome::LoadOriginal(None));
    }
    // Option and policy conflicts always reject: the loader asked for
    // something it cannot have.
    let pipeline = Pipeline::build(policy, req.popt, ctx.heap).map_err(|e| log_err(ctx, e))?;
    let mut result = compile(ctx, facts, policy, &pipeline, req);
    // `stack_promote` keeps values in registers that the program parked in
    // frame slots; the registers it needs can force ePass to add spill slots
    // that do not fit (a call chain over 512 bytes, a frame that is full).
    // The program is no worse off without the pass, so try that before
    // giving up on it.
    if matches!(&result, Err(e) if e.kind == ErrorKind::NoStack) {
        if let Some(p2) = pipeline.without("stack_promote", ctx.heap)? {
            crate::ctx_log!(ctx, Level::Info, "epass: no stack space; retrying without stack_promote\n");
            let second = compile(ctx, facts, policy, &p2, req);
            if second.is_ok() {
                result = second;
            }
        }
    }
    match result {
        Ok(out) => Ok(Outcome::Compiled(out)),
        Err(e) => {
            let e = log_err(ctx, e);
            if e.kind == ErrorKind::Interrupted {
                return Err(e);
            }
            match pipeline.on_failure(is_ir) {
                Disposition::LoadOriginal => {
                    crate::ctx_log!(ctx, Level::Warn, "epass: loading the original program\n");
                    Ok(Outcome::LoadOriginal(Some(e)))
                }
                Disposition::Reject => Err(e),
            }
        }
    }
}

fn log_err(ctx: &Ctx<'_>, e: Error) -> Error {
    crate::ctx_log!(ctx, Level::Error, "epass: {}\n", e);
    e
}

/// Lift or decode, run the pipeline, generate code.
pub fn compile<'h>(
    ctx: &Ctx<'h>,
    facts: &dyn Facts,
    policy: &Policy<'_>,
    pipeline: &Pipeline<'_>,
    req: &Request<'_>,
) -> Result<Output<'h>> {
    let g = &req.gopt;
    let isa = target_isa(g, facts, &req.input);
    let opts = Options {
        throw_ret: g.throw_ret,
        poison_throw: g.poison,
        verify_each: g.verify_each,
        allow_ecall: policy.allow_ecall,
        big_endian: g.big_endian,
        isa,
        func_start: 0,
        func_end: u32::MAX,
    };
    let co = CgOptions {
        isa,
        big_endian: g.big_endian,
        ra_colors: g.ra_colors,
        check: g.check,
        refine_spills: g.refine_spills,
    };
    let cx = PassCx { ctx, facts, opts: &opts };
    if let Input::Bytecode(p) = req.input {
        let table = subprog::find_functions(ctx, p, req.func_starts)?;
        if table.len() > 1 {
            if !g.subprog {
                return Err(Error::unsupported("subprograms are disabled (nosubprog)"));
            }
            return compile_program(ctx, facts, pipeline, &cx, &co, p, &table);
        }
    }
    let mut f = load(ctx, facts, req.input)?;
    pipeline.run(&mut f, &cx)?;
    let enc = cg::compile(&mut f, ctx, &co)?;
    let offsets = match req.input {
        Input::Bytecode(p) => dense_offsets(ctx, p.len(), enc.insns.len(), enc.offsets.as_slice(), false)?,
        Input::Ir(_) => FVec::new(ctx.heap),
    };
    crate::ctx_log!(
        ctx,
        Level::Info,
        "epass: {} -> {} instructions (isa v{})\n",
        match req.input {
            Input::Bytecode(p) => p.len(),
            Input::Ir(_) => 0,
        },
        enc.insns.len(),
        co.isa as u8
    );
    let (origins, starts) = match req.input {
        Input::Bytecode(_) => {
            let mut st = FVec::new(ctx.heap);
            st.push(0)?;
            (enc.origins, st)
        }
        Input::Ir(_) => (FVec::new(ctx.heap), FVec::new(ctx.heap)),
    };
    Ok(Output { insns: enc.insns, offsets, origins, starts })
}

/// Run `pipeline` over every function of the request exactly as [`compile`]
/// does before code generation (the same lifting, parameters and per-function
/// options), and hand each result to `visit(k, start, &f, &cx)` in program
/// order: function index, first slot, function, pass context. A program
/// without subprograms is one call with `k = 0, start = 0`. Search drivers
/// use it to enumerate the directive candidates of `forget` and `flip` with
/// the numbering the compile of the same request will see.
pub fn visit_functions<'h>(
    ctx: &Ctx<'h>,
    facts: &dyn Facts,
    policy: &Policy<'_>,
    pipeline: &Pipeline<'_>,
    req: &Request<'_>,
    visit: &mut dyn FnMut(usize, u32, &Function<'h>, &PassCx<'_, 'h>) -> Result<()>,
) -> Result<()> {
    let g = &req.gopt;
    let opts = Options {
        throw_ret: g.throw_ret,
        poison_throw: g.poison,
        verify_each: g.verify_each,
        allow_ecall: policy.allow_ecall,
        big_endian: g.big_endian,
        isa: target_isa(g, facts, &req.input),
        func_start: 0,
        func_end: u32::MAX,
    };
    let cx = PassCx { ctx, facts, opts: &opts };
    if let Input::Bytecode(p) = req.input {
        let table = subprog::find_functions(ctx, p, req.func_starts)?;
        let nf = table.len();
        if nf > 1 {
            let params = function_params(ctx, facts, p, &table)?;
            for k in 0..nf {
                let (start, code) = function_code(p, &table, k)?;
                let end = start + code.len();
                let env = lift::FuncEnv { starts: table.starts.as_slice(), index: k, params: params.as_slice() };
                let mut f = lift::lift_function(code, &env, facts, ctx).map_err(|e| match e.pos {
                    Some(pc) if e.kind != ErrorKind::OutOfMemory => e.at(pc + start as u32),
                    _ => e,
                })?;
                let func_end = if k + 1 < nf { end as u32 } else { u32::MAX };
                let opts_k = Options { func_start: start as u32, func_end, ..opts };
                let cx_k = PassCx { ctx, facts, opts: &opts_k };
                pipeline.run(&mut f, &cx_k)?;
                visit(k, start as u32, &f, &cx_k)?;
            }
            return Ok(());
        }
    }
    let mut f = load(ctx, facts, req.input)?;
    pipeline.run(&mut f, &cx)?;
    visit(0, 0, &f, &cx)
}

/// A program with subprograms: lift, optimize and generate code for each
/// function on its own, then link them in their original order.
fn compile_program<'h>(
    ctx: &Ctx<'h>,
    facts: &dyn Facts,
    pipeline: &Pipeline<'_>,
    cx: &PassCx<'_, 'h>,
    co: &CgOptions,
    p: &[BpfInsn],
    table: &subprog::Table<'h>,
) -> Result<Output<'h>> {
    let heap = ctx.heap;
    let nf = table.len();
    let params = function_params(ctx, facts, p, table)?;
    let reach = function_reach(ctx, facts, p, table, params.as_slice())?;
    let mut funcs: FVec<'h, subprog::Compiled<'h>> = FVec::new(heap);
    for k in 0..nf {
        let start = *table.starts.get(k).ok_or(Error::internal("function start"))? as usize;
        let end = match table.starts.get(k + 1) {
            Some(&e) => e as usize,
            None => p.len(),
        };
        let code = p.get(start..end).ok_or(Error::internal("function range"))?;
        let one = || -> Result<cg::Encoded<'h>> {
            let env = lift::FuncEnv { starts: table.starts.as_slice(), index: k, params: params.as_slice() };
            let mut f = lift::lift_function(code, &env, facts, ctx).map_err(|e| match e.pos {
                Some(pc) if e.kind != ErrorKind::OutOfMemory => e.at(pc + start as u32),
                _ => e,
            })?;
            // The references of the bytecode, not of the lifted function: the
            // lifter drops code that only a libbpf poison call falls into
            // (dead for the verifier, but its calls and function references
            // still count as edges of the verifier's CFG).
            let before = referenced_in_code(ctx, code, start, table)?;
            // The slot range this function owns: directives that name a
            // function by its first slot (`@START`) or an original index.
            let func_end = if k + 1 < nf { end as u32 } else { u32::MAX };
            let opts_k = Options { func_start: start as u32, func_end, ..*cx.opts };
            let cx_k = PassCx { ctx: cx.ctx, facts: cx.facts, opts: &opts_k };
            pipeline.run(&mut f, &cx_k)?;
            keep_references(&mut f, ctx, &before)?;
            cg::compile_with(&mut f, ctx, co, Some(reach.as_slice()))
        };
        let enc = one().inspect_err(|_| {
            crate::ctx_log!(ctx, Level::Info, "epass: function {} of {} (slots {}..{}) failed\n", k, nf, start, end);
        })?;
        crate::ctx_log!(
            ctx,
            Level::Debug,
            "epass: function {} (slots {}..{}): {} -> {} instructions, frame {} -> {} bytes\n",
            k,
            start,
            end,
            code.len(),
            enc.insns.len(),
            enc.stack.orig,
            enc.stack.total
        );
        funcs.push(subprog::Compiled { enc })?;
    }
    let linked = subprog::link(ctx, table, funcs.as_slice())?;
    // Original slot -> output slot, and output slot -> original slot.
    let n_out = linked.insns.len();
    let mut offsets: FVec<'h, u32> = FVec::with_capacity(heap, p.len() + 1)?;
    let mut origins: FVec<'h, u32> = FVec::with_capacity(heap, n_out)?;
    for (k, c) in funcs.iter().enumerate() {
        ctx.tick()?;
        let start = *table.starts.get(k).ok_or(Error::internal("function start"))?;
        let end = table.starts.get(k + 1).copied().unwrap_or(p.len() as u32);
        let base = *linked.starts.get(k).ok_or(Error::internal("output start"))?;
        let local = dense_offsets(ctx, (end - start) as usize, c.enc.insns.len(), c.enc.offsets.as_slice(), true)?;
        // The local map has one more entry than the function has slots: its
        // last entry is the function's own end, which belongs to the next
        // function, so it is dropped.
        for &v in local.iter().take((end - start) as usize) {
            offsets.push(base + v)?;
        }
        // Function-local origins become program slots (a `forget` tag gets
        // the same offset; the search driver subtracts it again).
        for &o in c.enc.origins.iter() {
            origins.push(if o == u32::MAX { o } else { o + start })?;
        }
    }
    offsets.push(u32::try_from(n_out).map_err(|_| Error::limit("output too long"))?)?;
    crate::ctx_log!(
        ctx,
        Level::Info,
        "epass: {} -> {} instructions in {} functions (isa v{})\n",
        p.len(),
        n_out,
        nf,
        co.isa as u8
    );
    Ok(Output { insns: linked.insns, offsets, origins, starts: linked.starts })
}

/// The slots `[start, end)` of function `k`.
fn function_code<'p>(p: &'p [BpfInsn], table: &subprog::Table<'_>, k: usize) -> Result<(usize, &'p [BpfInsn])> {
    let start = *table.starts.get(k).ok_or(Error::internal("function start"))? as usize;
    let end = match table.starts.get(k + 1) {
        Some(&e) => e as usize,
        None => p.len(),
    };
    Ok((start, p.get(start..end).ok_or(Error::internal("function range"))?))
}

/// The parameters of every function (see [`lift::FuncEnv::params`]): what a
/// function reads before writing, where a bpf-to-bpf call reads the callee's
/// parameters. Computed callees first (the verifier refuses recursion, so
/// the call graph is acyclic); only functions that some bpf-to-bpf call
/// targets are lifted for this, the others keep 0 (no caller passes them
/// anything).
fn function_params<'h>(ctx: &Ctx<'h>, facts: &dyn Facts, p: &[BpfInsn], table: &subprog::Table<'h>) -> Result<FVec<'h, u16>> {
    let heap = ctx.heap;
    let nf = table.len();
    let mut params: FVec<'h, u16> = FVec::new(heap);
    params.resize(nf, 0)?;
    // (caller, callee) of every bpf-to-bpf call.
    let mut edges: FVec<'h, (u32, u32)> = FVec::new(heap);
    for k in 0..nf {
        let (start, code) = function_code(p, table, k)?;
        let mut pc = 0usize;
        while let Some(&i) = code.get(pc) {
            ctx.tick()?;
            if i.code == (class::LD | crate::bpf::mode::IMM | crate::bpf::size::DW) {
                pc += 2;
                continue;
            }
            if i.code == (class::JMP | jmp::CALL) && i.src == crate::bpf::call::LOCAL {
                let t = (start + pc) as i64 + i64::from(i.imm) + 1;
                let t = u32::try_from(t).ok().and_then(|t| table.starts.as_slice().binary_search(&t).ok());
                if let Some(t) = t {
                    edges.push((k as u32, t as u32))?;
                }
            }
            pc += 1;
        }
    }
    if edges.is_empty() {
        return Ok(params);
    }
    let mut needed: FVec<'h, bool> = FVec::new(heap);
    needed.resize(nf, false)?;
    for &(_, t) in edges.iter() {
        if let Some(x) = needed.get_mut(t as usize) {
            *x = true;
        }
    }
    let mut done: FVec<'h, bool> = FVec::new(heap);
    done.resize(nf, false)?;
    for k in 0..nf {
        if !needed.get(k).copied().unwrap_or(false) {
            if let Some(x) = done.get_mut(k) {
                *x = true;
            }
        }
    }
    // Rounds: lift every function whose callees are all done.
    for _round in 0..=nf {
        let mut progress = false;
        for k in 0..nf {
            ctx.tick()?;
            if done.get(k).copied().unwrap_or(true) {
                continue;
            }
            let ready = edges.iter().all(|&(from, to)| from as usize != k || done.get(to as usize).copied().unwrap_or(true));
            if !ready {
                continue;
            }
            let (start, code) = function_code(p, table, k)?;
            let env = lift::FuncEnv { starts: table.starts.as_slice(), index: k, params: params.as_slice() };
            let f = lift::lift_function(code, &env, facts, ctx).map_err(|e| match e.pos {
                Some(pc) if e.kind != ErrorKind::OutOfMemory => e.at(pc + start as u32),
                _ => e,
            })?;
            let m = lift::param_mask(&f);
            if let Some(x) = params.get_mut(k) {
                *x = m;
            }
            if let Some(x) = done.get_mut(k) {
                *x = true;
            }
            progress = true;
        }
        if !progress {
            break;
        }
    }
    if done.iter().any(|&d| !d) {
        return Err(Error::unsupported("recursive call graph"));
    }
    Ok(params)
}

/// What every function that some call or function reference targets can
/// reach through each parameter in the frame of its caller
/// ([`crate::analysis::facts::param_reach`]), computed callees and
/// callbacks first. The summaries are taken from the functions as lifted:
/// the passes only fold or delete accesses, and codegen keeps every access
/// the function makes through a pointer argument at its address (its own
/// slots are in its own frame). A function on a cycle of references (a
/// timer callback that re-arms itself with its caller) or one that is not
/// referenced keeps the all-unknown summary.
fn function_reach<'h>(
    ctx: &Ctx<'h>,
    facts: &dyn Facts,
    p: &[BpfInsn],
    table: &subprog::Table<'h>,
    params: &[u16],
) -> Result<FVec<'h, crate::analysis::facts::ReachSummary>> {
    use crate::analysis::facts::{reach_summary, Reach};
    let heap = ctx.heap;
    let nf = table.len();
    let mut reach: FVec<'h, crate::analysis::facts::ReachSummary> = FVec::new(heap);
    reach.resize(nf, Reach::UNKNOWN_SUMMARY)?;
    // (function, target) of every call and function reference.
    let mut edges: FVec<'h, (u32, u32)> = FVec::new(heap);
    for k in 0..nf {
        let (start, code) = function_code(p, table, k)?;
        let mut pc = 0usize;
        while let Some(&i) = code.get(pc) {
            ctx.tick()?;
            let is_ld = i.code == (class::LD | crate::bpf::mode::IMM | crate::bpf::size::DW);
            let target = if (is_ld && i.src == crate::bpf::PSEUDO_FUNC) || (i.code == (class::JMP | jmp::CALL) && i.src == crate::bpf::call::LOCAL) {
                let t = (start + pc) as i64 + i64::from(i.imm) + 1;
                u32::try_from(t).ok().and_then(|t| table.starts.as_slice().binary_search(&t).ok())
            } else {
                None
            };
            if let Some(t) = target {
                if t != k {
                    edges.push((k as u32, t as u32))?;
                }
            }
            pc += if is_ld { 2 } else { 1 };
        }
    }
    if edges.is_empty() {
        return Ok(reach);
    }
    let mut todo: FVec<'h, bool> = FVec::new(heap);
    todo.resize(nf, false)?;
    for &(_, t) in edges.iter() {
        if let Some(x) = todo.get_mut(t as usize) {
            *x = true;
        }
    }
    for _round in 0..=nf {
        let mut progress = false;
        for k in 0..nf {
            ctx.tick()?;
            if !todo.get(k).copied().unwrap_or(false) {
                continue;
            }
            let ready = edges.iter().all(|&(from, to)| from as usize != k || !todo.get(to as usize).copied().unwrap_or(false));
            if !ready {
                continue;
            }
            let (start, code) = function_code(p, table, k)?;
            let env = lift::FuncEnv { starts: table.starts.as_slice(), index: k, params };
            let f = lift::lift_function(code, &env, facts, ctx).map_err(|e| match e.pos {
                Some(pc) if e.kind != ErrorKind::OutOfMemory => e.at(pc + start as u32),
                _ => e,
            })?;
            let s = reach_summary(&f, reach.as_slice(), ctx)?;
            if let Some(x) = reach.get_mut(k) {
                *x = s;
            }
            if let Some(x) = todo.get_mut(k) {
                *x = false;
            }
            progress = true;
        }
        if !progress {
            break;
        }
    }
    Ok(reach)
}

/// The functions that the bytecode `code` of the function starting at slot
/// `start` calls or takes the address of (itself excluded), ascending.
fn referenced_in_code<'h>(ctx: &Ctx<'h>, code: &[BpfInsn], start: usize, table: &subprog::Table<'h>) -> Result<FVec<'h, u32>> {
    let mut out: FVec<'h, u32> = FVec::new(ctx.heap);
    let me = table.starts.as_slice().binary_search(&(start as u32)).ok();
    let mut pc = 0usize;
    while let Some(&i) = code.get(pc) {
        ctx.tick()?;
        let is_ld = i.code == (class::LD | crate::bpf::mode::IMM | crate::bpf::size::DW);
        if (is_ld && i.src == crate::bpf::PSEUDO_FUNC) || (i.code == (class::JMP | jmp::CALL) && i.src == crate::bpf::call::LOCAL) {
            let t = (start + pc) as i64 + i64::from(i.imm) + 1;
            if let Some(t) = u32::try_from(t).ok().and_then(|t| table.starts.as_slice().binary_search(&t).ok()) {
                if Some(t) != me {
                    out.push(t as u32)?;
                }
            }
        }
        pc += if is_ld { 2 } else { 1 };
    }
    out.as_mut_slice().sort_unstable();
    let mut last = None;
    out.retain(|&x| {
        let keep = last != Some(x);
        last = Some(x);
        keep
    });
    Ok(out)
}

/// The functions that `f` calls or takes the address of, ascending.
fn referenced<'h>(f: &Function<'h>, ctx: &Ctx<'h>) -> Result<FVec<'h, u32>> {
    let mut out: FVec<'h, u32> = FVec::new(f.heap());
    for b in f.blocks() {
        for i in f.iter_block(b) {
            ctx.tick()?;
            match f.op(i)? {
                Op::Call { callee: Callee::Local(id), .. } => {
                    out.push(id.0)?;
                }
                Op::LdSym { kind: SymKind::Func, imm } => {
                    out.push(u32::try_from(imm).map_err(|_| Error::internal("function index"))?)?;
                }
                _ => {}
            }
        }
    }
    out.as_mut_slice().sort_unstable();
    let mut last = None;
    out.retain(|&x| {
        let keep = last != Some(x);
        last = Some(x);
        keep
    });
    Ok(out)
}

/// A pass may delete the only call or reference to a function (a branch it
/// folds, a block it proves dead). The verifier counts every call and
/// function reference as a control-flow edge whatever the values, and
/// rejects a subprogram that no instruction refers to, so each reference
/// that disappeared is replaced by a bare `ld_imm64` of the function in the
/// entry block. Nothing reads it, and it is never removed afterwards.
fn keep_references<'h>(f: &mut Function<'h>, ctx: &Ctx<'h>, before: &FVec<'h, u32>) -> Result<()> {
    let after = referenced(f, ctx)?;
    let entry = f.entry();
    for &id in before.iter() {
        if after.as_slice().binary_search(&id).is_err() && id != f.func_index() {
            crate::ctx_log!(ctx, Level::Debug, "epass: keeping a reference to function {}\n", id);
            f.insert(At::BeforeTerminator(entry), Op::LdSym { kind: SymKind::Func, imm: u64::from(id) }, &[])?;
        }
    }
    Ok(())
}

/// The input as a validated function.
pub fn load<'h>(ctx: &Ctx<'h>, facts: &dyn Facts, input: Input<'_>) -> Result<Function<'h>> {
    match input {
        Input::Bytecode(p) => crate::lift::lift(p, facts, ctx),
        Input::Ir(blob) => crate::bin::decode(blob, ctx.heap, ctx),
    }
}

/// Expand codegen's sparse `(origin, first emitted)` pairs into one entry
/// per input slot plus the end. With `inside`, an instruction that has no
/// survivor after it in this function maps to the function's last output
/// instruction rather than to the end, which belongs to the next function.
pub fn dense_offsets<'h>(
    ctx: &Ctx<'h>,
    n_in: usize,
    n_out: usize,
    pairs: &[(u32, u32)],
    inside: bool,
) -> Result<FVec<'h, u32>> {
    const NONE: u32 = u32::MAX;
    let mut map = FVec::with_capacity(ctx.heap, n_in + 1)?;
    map.resize(n_in + 1, NONE)?;
    for &(o, e) in pairs {
        if let Some(slot) = map.as_mut_slice().get_mut(o as usize) {
            if *slot == NONE {
                *slot = e;
            }
        }
    }
    let end = u32::try_from(n_out).map_err(|_| Error::limit("output too long"))?;
    let s = map.as_mut_slice();
    if let Some(last) = s.last_mut() {
        *last = end;
    }
    // The program entry stays the entry, whatever prologue codegen added.
    if let Some(first) = s.first_mut() {
        *first = 0;
    }
    let mut next = if inside { end.saturating_sub(1) } else { end };
    for (k, v) in s.iter_mut().enumerate().rev() {
        if k + 1 == n_in + 1 {
            // The end sentinel stays the end.
            next = if inside { end.saturating_sub(1) } else { end };
            continue;
        }
        if *v == NONE {
            *v = next;
        }
        next = *v;
    }
    Ok(map)
}
