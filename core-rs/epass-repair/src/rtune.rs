//! Search over verifier hint records: the candidates of the `forget` search ([`crate::tune`]), evaluated as
//! `BPF_HINT_GENERALIZE` records on the **unmodified** program instead of as rewrites.
//!
//! A `forget` candidate is a phi at a join: register `reg` at the first instruction `at` of a join block of the
//! function that starts at slot `func`. Forgetting its value there is exactly what a record "generalize `reg` at
//! instruction `func + at`" asks the verifier to do, without changing a byte of the program; the kernel applies it
//! only if its own value lies inside the record's range. The candidates come from [`crate::tune::list_candidates`]
//! (lifting and the optimising passes, no code generation), so the search also runs on programs ePass cannot
//! compile.
//!
//! Search (the strategy of [`crate::tune::tune`], with the kernel's verdict and `processed` count as the cost):
//!
//! 1. *try-all*: one load with a full-range record at every provably-scalar, non-loop candidate.
//! 2. *singles*: every candidate on its own, full range; a value the passes prove below 2^32 whose full-range
//!    record does not pay is tried with the range [0, 2^32-1] (a later check may need that bound).
//! 3. *combine* the best 24 gains, best first, keeping each that still pays.
//! 4. *refine* each kept record: the [0, 2^32-1] variant in its place, then full-range records for r1 to r5 at the
//!    same instruction (what the `rand` idiom's helper call does to them in the rewrite).
//! 5. *minimize*: drop records while the cost stays within 2 % of the best.
//!
//! The budget counts loads of distinct record sets. Stack slots are not searched: the candidate list names
//! registers only.

use std::collections::HashMap;
use std::time::Instant;

use epass_core::bpf::BpfInsn;
use epass_core::passes::forget::Candidate;

use crate::drive::{hint_channel, open, Config, Obj};
use crate::hints::{self, Layout, Record, GENERALIZE, LOC_REG};
use crate::tune::{headline, list_candidates, Trial, TuneConfig};
use crate::vlog;

/// How a candidate becomes records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Variant {
    /// Its register, full range.
    Full,
    /// Its register, [0, 2^32-1] (unsigned and signed).
    U32,
    /// `Full` plus r1..r5 full range at the same instruction.
    Clobber,
    /// `U32` plus r1..r5 full range at the same instruction.
    U32Clobber,
}

impl Variant {
    pub fn name(self) -> &'static str {
        match self {
            Variant::Full => "full",
            Variant::U32 => "u32",
            Variant::Clobber => "full+r1-r5",
            Variant::U32Clobber => "u32+r1-r5",
        }
    }
}

/// A set of `(candidate index, variant)`.
pub type Atoms = Vec<(usize, Variant)>;

/// One `GENERALIZE` record on a register, at an absolute slot of the relocated program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KRec {
    pub abs: u32,
    pub reg: u8,
    pub umin: u64,
    pub umax: u64,
    pub smin: i64,
    pub smax: i64,
}

impl KRec {
    fn full(abs: u32, reg: u8) -> KRec {
        KRec { abs, reg, umin: 0, umax: u64::MAX, smin: i64::MIN, smax: i64::MAX }
    }
    fn u32(abs: u32, reg: u8) -> KRec {
        KRec { abs, reg, umin: 0, umax: u64::from(u32::MAX), smin: 0, smax: i64::from(u32::MAX) }
    }
}

/// The records of candidate `c` under variant `v`.
pub fn records_of(c: &Candidate, v: Variant) -> Vec<KRec> {
    let abs = c.func + c.at;
    let mut out = vec![match v {
        Variant::Full | Variant::Clobber => KRec::full(abs, c.reg),
        Variant::U32 | Variant::U32Clobber => KRec::u32(abs, c.reg),
    }];
    if matches!(v, Variant::Clobber | Variant::U32Clobber) {
        out.extend((1..=5u8).filter(|&r| r != c.reg).map(|r| KRec::full(abs, r)));
    }
    out
}

/// The records of a set of `(candidate, variant)`: the candidates' own records first; an r1..r5 record of a
/// clobber variant only where no candidate of the set names that register at that instruction. Sorted.
pub fn set_records(cands: &[Candidate], set: &[(usize, Variant)]) -> Vec<KRec> {
    let mut own: Vec<KRec> = Vec::new();
    let mut extra: Vec<KRec> = Vec::new();
    for &(k, v) in set {
        let Some(c) = cands.get(k) else { continue };
        let r = records_of(c, v);
        own.push(r[0]);
        extra.extend_from_slice(&r[1..]);
    }
    for e in extra {
        if !own.iter().any(|o| o.abs == e.abs && o.reg == e.reg) {
            own.push(e);
        }
    }
    own.sort();
    own.dedup_by_key(|r| (r.abs, r.reg));
    own
}

/// The section records for `recs` of program `prog` whose functions are `layout`; records that cannot be keyed
/// (slot outside every named function) are returned in the second vector.
pub fn name_records(prog: &str, layout: &Layout, insns: &[BpfInsn], recs: &[KRec]) -> (Vec<Record>, Vec<KRec>) {
    let (mut named, mut unnamed) = (Vec::new(), Vec::new());
    for r in recs {
        match (layout.locate(r.abs), insns.get(r.abs as usize)) {
            (Some((f, off)), Some(i)) => named.push(Record {
                prog: prog.to_string(),
                func: f.to_string(),
                off,
                kind: GENERALIZE,
                loc_kind: LOC_REG,
                loc: i16::from(r.reg),
                insn_code: i.code,
                insn_regs: hints::insn_regs(i),
                umin: r.umin,
                umax: r.umax,
                smin: r.smin,
                smax: r.smax,
            }),
            _ => unnamed.push(*r),
        }
    }
    (named, unnamed)
}

/// Why the search could not run.
#[derive(Clone, Debug)]
pub enum RecError {
    /// The kernel has no hint channel (message says why).
    NoChannel(String),
    /// The driver's loader cannot get the original program verified (the kernel refuses the load before the
    /// verifier runs: program type or attach target it does not set up, e.g. struct_ops); nothing to search.
    NotVerified(String),
    Other(String),
}

#[derive(Clone, Debug, Default)]
pub struct RecReport {
    pub orig_insns: usize,
    pub sec: String,
    pub prog: String,
    pub orig: Trial,
    pub cands: Vec<Candidate>,
    /// Why the candidate list is empty, when it is.
    pub cand_error: Option<String>,
    pub trials: Vec<Trial>,
    /// Kept `(candidate, variant)`, empty when nothing pays.
    pub set: Vec<(usize, Variant)>,
    pub best: Option<Trial>,
    /// Records of `set` at slots of the relocated program, and in section form.
    pub records: Vec<KRec>,
    pub named: Vec<Record>,
    /// Records outside every named function (no `func_info`): not stored.
    pub unnamed: Vec<KRec>,
    pub layout: Layout,
    /// The relocated original program (what the records refer to).
    pub insns: Vec<BpfInsn>,
    pub probed: usize,
    pub loads: u32,
    pub load_us: u64,
    pub wall_us: u64,
    /// The part of `wall_us` that went into opening the object (maps, BTF, relocation).
    pub open_us: u64,
    pub stopped: String,
}

impl RecReport {
    pub fn best_cost(&self) -> Option<u64> {
        self.best.as_ref().and_then(|t| t.processed)
    }
}

/// `hints: N records, A applied, I ignored` of a level-4 log.
pub fn hint_counts(log: &str) -> Option<(u64, u64, u64)> {
    let l = log.lines().find_map(|l| l.strip_prefix("hints: "))?;
    let n: Vec<u64> = l.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect();
    match n.as_slice() {
        [a, b, c, ..] => Some((*a, *b, *c)),
        _ => None,
    }
}

struct RT<'a> {
    cfg: &'a TuneConfig,
    o: Obj,
    cands: Vec<Candidate>,
    cache: HashMap<Vec<KRec>, Trial>,
    trials: Vec<Trial>,
    probed: Vec<bool>,
    loads: u32,
    load_us: u64,
    t0: Instant,
    stop: String,
}

impl RT<'_> {
    fn out_of_budget(&mut self) -> bool {
        if self.loads >= self.cfg.budget {
            if self.stop.is_empty() {
                self.stop = "load budget".into();
            }
            return true;
        }
        if self.cfg.max_secs > 0 && self.t0.elapsed().as_secs() >= self.cfg.max_secs {
            self.stop = "time cap".into();
            return true;
        }
        false
    }

    fn load(&mut self, recs: &[KRec]) -> Trial {
        let kb: Vec<[u8; 40]> = recs
            .iter()
            .map(|r| {
                Record {
                    prog: String::new(),
                    func: String::new(),
                    off: 0,
                    kind: GENERALIZE,
                    loc_kind: LOC_REG,
                    loc: i16::from(r.reg),
                    insn_code: 0,
                    insn_regs: 0,
                    umin: r.umin,
                    umax: r.umax,
                    smin: r.smin,
                    smax: r.smax,
                }
                .kernel_bytes(r.abs)
            })
            .collect();
        let lr = self.o.load_hinted(&self.o.insns, 0, 1 << 20, &kb);
        self.load_us += lr.wall_us;
        let p = vlog::parse(&lr.log);
        let ok = lr.fd.is_some();
        Trial {
            ndirs: recs.len(),
            out_insns: self.o.insns.len(),
            compiled: true,
            accepted: ok,
            errno: lr.errno,
            processed: p.stats.processed,
            total_states: p.stats.total_states,
            peak_states: p.stats.peak_states,
            max_spi: p.stats.max_states_per_insn,
            vtime_us: p.stats.verification_time_us,
            load_us: lr.wall_us,
            msg: if ok { String::new() } else { headline(&p.msgs) },
            note: hint_counts(&lr.log).map_or(String::new(), |(_, a, i)| format!("applied={a} ignored={i}")),
            ..Default::default()
        }
    }

    fn record(&mut self, mut t: Trial) -> Trial {
        t.n = self.trials.len() as u32;
        if self.cfg.verbose {
            eprintln!(
                "[{:>3}] {:<8} {:<10} recs={:<3} acc={} processed={} {} {}",
                t.n,
                t.phase,
                t.place,
                t.ndirs,
                u8::from(t.accepted),
                t.processed.map_or("-".to_string(), |v| v.to_string()),
                t.note,
                t.msg
            );
        }
        self.trials.push(t.clone());
        t
    }

    /// Cost of `set` (processed if accepted, else `u64::MAX`).
    fn eval(&mut self, set: &[(usize, Variant)], phase: &str) -> (u64, Trial) {
        let recs = set_records(&self.cands, set);
        let variant = if set.len() == 1 { set[0].1.name().to_string() } else { format!("{}", set.len()) };
        let t = if let Some(prev) = self.cache.get(&recs) {
            let mut t = prev.clone();
            t.cached = true;
            t.load_us = 0;
            t
        } else {
            self.loads += 1;
            let t = self.load(&recs);
            self.cache.insert(recs, t.clone());
            t
        };
        let mut t = t;
        t.phase = phase.into();
        t.place = variant;
        let t = self.record(t);
        let cost = if t.accepted { t.processed.unwrap_or(u64::MAX - 1) } else { u64::MAX };
        (cost, t)
    }

    fn gains(&self, new: u64, best: u64) -> bool {
        if new == u64::MAX {
            return false;
        }
        best == u64::MAX || new.saturating_mul(100) <= best.saturating_mul(100 - self.cfg.min_gain_pct.min(99))
    }

    fn u32_ok(&self, k: usize) -> bool {
        self.cands.get(k).is_some_and(|c| c.fits32 && c.scalar)
    }
}

/// Run the record search on one program.
pub fn tune_records(cfg: &TuneConfig) -> Result<RecReport, RecError> {
    let t0 = Instant::now();
    hint_channel().map_err(RecError::NoChannel)?;
    let dcfg = Config {
        obj: cfg.obj.clone(),
        prog: cfg.prog.clone(),
        max_rounds: 0,
        gopt: cfg.gopt.clone(),
        base_popt: cfg.base_popt.clone(),
        verbose: false,
        out: None,
        prog_type: cfg.prog_type.clone(),
        run_inputs: Vec::new(),
        run_ctx: Vec::new(),
        map_init: Vec::new(),
        apply: None,
        level: 1,
        tighten: 0,
        ranges: None,
    };
    let o = open(&dcfg).map_err(RecError::Other)?;
    let prog = o.name.to_string_lossy().into_owned();
    let layout = Layout::new(o.funcs.clone(), o.insns.len() as u32);
    let mut rep = RecReport { orig_insns: o.insns.len(), sec: o.sec.clone(), prog: prog.clone(), layout, insns: o.insns.clone(), open_us: t0.elapsed().as_micros() as u64, ..Default::default() };
    let mut rt = RT { cfg, o, cands: Vec::new(), cache: HashMap::new(), trials: Vec::new(), probed: Vec::new(), loads: 0, load_us: 0, t0, stop: String::new() };
    // The original, without records.
    let mut ot = rt.load(&[]);
    if !ot.accepted && ot.msg.contains("prog BTF") && rt.o.func_type_id > 0 {
        rt.o.use_btf = true;
        ot = rt.load(&[]);
        ot.note = "loaded with prog BTF + func_info".into();
    }
    ot.phase = "orig".into();
    if !ot.accepted && ot.processed.unwrap_or(0) == 0 {
        return Err(RecError::NotVerified(format!("the original program is refused before verification (errno {}): {}", ot.errno, ot.msg)));
    }
    rt.cache.insert(Vec::new(), ot.clone());
    rep.orig = rt.record(ot.clone());
    let base = if ot.accepted { ot.processed.unwrap_or(u64::MAX - 1) } else { u64::MAX };
    match list_candidates(&rt.o.insns, &rt.o.facts, &cfg.gopt, &cfg.base_popt) {
        Ok(c) => rt.cands = c,
        Err(e) => rep.cand_error = Some(e.lines().next().unwrap_or("").to_string()),
    }
    // A candidate whose slot the kernel would refuse (cannot happen for a join block's first instruction) is left out.
    let insns = rt.o.insns.clone();
    rt.cands.retain(|c| hints::valid_slot(&insns, c.func + c.at));
    rt.probed = vec![false; rt.cands.len()];
    rep.cands = rt.cands.clone();
    let n = rt.cands.len();
    let mut group_a: Vec<usize> = (0..n).filter(|&i| !rt.cands[i].loop_header && rt.cands[i].scalar).collect();
    group_a.sort_by_key(|&i| (!rt.cands[i].fits32, std::cmp::Reverse(rt.cands[i].const_inputs), i));
    let group_b: Vec<usize> = (0..n).filter(|&i| !rt.cands[i].loop_header && !rt.cands[i].scalar).collect();
    let group_c: Vec<usize> = (0..n).filter(|&i| rt.cands[i].loop_header).collect();
    let mut order: Vec<usize> = group_a.iter().chain(group_b.iter()).copied().collect();
    if cfg.loops {
        order.extend(group_c.iter().copied());
    }
    let mut set: Vec<(usize, Variant)> = Vec::new();
    let mut best = base;
    let mut best_t: Option<Trial> = None;
    // 1. try-all
    if !group_a.is_empty() && !rt.out_of_budget() {
        let mut all: Vec<(usize, Variant)> = group_a.iter().map(|&i| (i, Variant::Full)).collect();
        all.sort();
        let (c, t) = rt.eval(&all, "all");
        if rt.gains(c, best) {
            best = c;
            set = all;
            best_t = Some(t);
        }
    }
    // 2. singles
    let mut gains: Vec<(u64, (usize, Variant))> = Vec::new();
    for &k in &order {
        if set.iter().any(|&(s, _)| s == k) {
            continue;
        }
        if rt.out_of_budget() {
            break;
        }
        rt.probed[k] = true;
        let (c, _) = rt.eval(&[(k, Variant::Full)], "single");
        if rt.gains(c, base) {
            gains.push((c, (k, Variant::Full)));
        } else if rt.u32_ok(k) && !rt.out_of_budget() {
            let (c2, _) = rt.eval(&[(k, Variant::U32)], "single");
            if rt.gains(c2, base) {
                gains.push((c2, (k, Variant::U32)));
            }
        }
    }
    // 3. combine
    gains.sort();
    for (cost, a) in gains.into_iter().take(24) {
        if set.iter().any(|&(s, _)| s == a.0) {
            continue;
        }
        if set.is_empty() {
            let (c, t) = rt.eval(&[a], "combine");
            best = c.min(cost);
            best_t = Some(t);
            set.push(a);
            continue;
        }
        if rt.out_of_budget() {
            break;
        }
        let mut cand = set.clone();
        cand.push(a);
        cand.sort();
        let (c, t) = rt.eval(&cand, "combine");
        if rt.gains(c, best) {
            best = c;
            set = cand;
            best_t = Some(t);
        }
    }
    // 4. refine
    if best_t.is_some() {
        let mut k = 0;
        while k < set.len() && !rt.out_of_budget() {
            let (c, v) = set[k];
            let mut tries: Vec<Variant> = Vec::new();
            if v == Variant::Full && rt.u32_ok(c) {
                tries.push(Variant::U32);
            }
            tries.push(Variant::Clobber);
            for nv in tries {
                if rt.out_of_budget() {
                    break;
                }
                let cur = set[k].1;
                let nv = match (cur, nv) {
                    (Variant::U32, Variant::Clobber) => Variant::U32Clobber,
                    (_, x) => x,
                };
                if nv == cur {
                    continue;
                }
                let mut cand = set.clone();
                cand[k] = (c, nv);
                let (cost, t) = rt.eval(&cand, "refine");
                if rt.gains(cost, best) {
                    best = cost;
                    set = cand;
                    best_t = Some(t);
                }
            }
            k += 1;
        }
    }
    // 5. minimize (delta debugging, as the rewrite search)
    if cfg.minimize && best_t.is_some() {
        let limit = best.saturating_add(best / 50);
        let mut parts = 2usize;
        while set.len() >= 2 && !rt.out_of_budget() {
            let chunk = set.len().div_ceil(parts);
            let mut found: Option<(Atoms, u64, Trial)> = None;
            for i in 0..parts {
                let lo = i * chunk;
                if lo >= set.len() {
                    break;
                }
                let hi = ((i + 1) * chunk).min(set.len());
                let rest: Vec<(usize, Variant)> = set.iter().enumerate().filter(|(j, _)| *j < lo || *j >= hi).map(|(_, &v)| v).collect();
                if rest.is_empty() || rt.out_of_budget() {
                    continue;
                }
                let (c, t) = rt.eval(&rest, "minimize");
                if c <= limit {
                    found = Some((rest, c, t));
                    break;
                }
            }
            match found {
                Some((rest, c, t)) => {
                    best = best.min(c);
                    set = rest;
                    best_t = Some(t);
                    parts = (parts - 1).max(2);
                }
                None => {
                    if parts >= set.len() {
                        break;
                    }
                    parts = (parts * 2).min(set.len());
                }
            }
        }
    }
    if rt.stop.is_empty() {
        rt.stop = if order.is_empty() { "no candidates".into() } else { "search exhausted".into() };
    }
    if let Some(t) = best_t {
        rep.records = set_records(&rt.cands, &set);
        let (named, unnamed) = name_records(&prog, &rep.layout, &rep.insns, &rep.records);
        rep.named = named;
        rep.unnamed = unnamed;
        rep.best = Some(t);
        rep.set = set;
    }
    rep.probed = rt.probed.iter().filter(|&&p| p).count();
    rep.loads = rt.loads;
    rep.load_us = rt.load_us;
    rep.trials = rt.trials;
    rep.stopped = rt.stop;
    rep.wall_us = t0.elapsed().as_micros() as u64;
    Ok(rep)
}

/// Every candidate as a full-range record, without loading anything: the offset test of the pipeline (where
/// does each record land in the program the loader sends?) on all join sites instead of the few a search keeps.
pub fn all_records(cfg: &TuneConfig) -> Result<RecReport, String> {
    let t0 = Instant::now();
    let dcfg = Config {
        obj: cfg.obj.clone(),
        prog: cfg.prog.clone(),
        max_rounds: 0,
        gopt: cfg.gopt.clone(),
        base_popt: cfg.base_popt.clone(),
        verbose: false,
        out: None,
        prog_type: cfg.prog_type.clone(),
        run_inputs: Vec::new(),
        run_ctx: Vec::new(),
        map_init: Vec::new(),
        apply: None,
        level: 1,
        tighten: 0,
        ranges: None,
    };
    let o = open(&dcfg)?;
    let prog = o.name.to_string_lossy().into_owned();
    let layout = Layout::new(o.funcs.clone(), o.insns.len() as u32);
    let mut cands = list_candidates(&o.insns, &o.facts, &cfg.gopt, &cfg.base_popt)?;
    cands.retain(|c| hints::valid_slot(&o.insns, c.func + c.at));
    let set: Atoms = (0..cands.len()).map(|k| (k, Variant::Full)).collect();
    let records = set_records(&cands, &set);
    let (named, unnamed) = name_records(&prog, &layout, &o.insns, &records);
    Ok(RecReport {
        orig_insns: o.insns.len(),
        sec: o.sec.clone(),
        prog,
        cands,
        set,
        records,
        named,
        unnamed,
        layout,
        insns: o.insns.clone(),
        stopped: "all candidates, no search".into(),
        wall_us: t0.elapsed().as_micros() as u64,
        ..Default::default()
    })
}

/// The records of `prog` in a section, placed in the relocated program with `layout` as a loader places them
/// (function start + offset) and checked as libbpf checks them (a real slot, the same opcode and registers).
/// Returns the placed records and the number dropped.
pub fn place_records(prog: &str, layout: &Layout, insns: &[BpfInsn], recs: &[Record]) -> (Vec<[u8; 40]>, usize) {
    let mut out = Vec::new();
    let mut dropped = 0;
    for r in recs.iter().filter(|r| r.prog == prog) {
        let ok = layout
            .place(&r.func, r.off)
            .filter(|&a| hints::valid_slot(insns, a))
            .filter(|&a| insns.get(a as usize).is_some_and(|i| i.code == r.insn_code && hints::insn_regs(i) == r.insn_regs));
        match ok {
            Some(a) => out.push(r.kernel_bytes(a)),
            None => dropped += 1,
        }
    }
    (out, dropped)
}

/// Re-measure a record set on the unmodified program with the search's own loader (one load).
pub fn measure(cfg: &TuneConfig, recs: &[KRec]) -> Result<Trial, String> {
    let dcfg = Config {
        obj: cfg.obj.clone(),
        prog: cfg.prog.clone(),
        max_rounds: 0,
        gopt: cfg.gopt.clone(),
        base_popt: cfg.base_popt.clone(),
        verbose: false,
        out: None,
        prog_type: cfg.prog_type.clone(),
        run_inputs: Vec::new(),
        run_ctx: Vec::new(),
        map_init: Vec::new(),
        apply: None,
        level: 1,
        tighten: 0,
        ranges: None,
    };
    let o = open(&dcfg)?;
    let mut rt = RT { cfg, o, cands: Vec::new(), cache: HashMap::new(), trials: Vec::new(), probed: Vec::new(), loads: 0, load_us: 0, t0: Instant::now(), stop: String::new() };
    Ok(rt.load(recs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(func: u32, at: u32, reg: u8, fits32: bool) -> Candidate {
        Candidate { at, reg, func, loop_header: false, inputs: 2, const_inputs: 1, fits32, scalar: true }
    }

    #[test]
    fn a_candidate_is_a_record_at_function_start_plus_at() {
        let c = cand(100, 7, 3, true);
        assert_eq!(records_of(&c, Variant::Full), vec![KRec::full(107, 3)]);
        assert_eq!(records_of(&c, Variant::U32), vec![KRec { abs: 107, reg: 3, umin: 0, umax: 0xffff_ffff, smin: 0, smax: 0xffff_ffff }]);
    }

    #[test]
    fn clobber_adds_r1_to_r5_but_not_twice_and_not_over_a_candidate() {
        let c = cand(0, 4, 2, false);
        let r = records_of(&c, Variant::Clobber);
        assert_eq!(r.len(), 5);
        assert_eq!(r.iter().map(|x| x.reg).collect::<Vec<_>>(), vec![2, 1, 3, 4, 5]);
        // A second candidate names r3 at the same instruction with the u32 range: its own record wins.
        let d = cand(0, 4, 3, true);
        let s = set_records(&[c, d], &[(0, Variant::Clobber), (1, Variant::U32)]);
        assert_eq!(s.len(), 5);
        let r3 = s.iter().find(|x| x.reg == 3).unwrap();
        assert_eq!(r3.umax, 0xffff_ffff);
    }

    #[test]
    fn hint_counts_reads_the_statistics_line() {
        let log = "processed 12 insns (limit 1000000) max_states_per_insn 0 total_states 1 peak_states 1 mark_read 0\nhints: 3 records, 7 applied, 2 ignored\n";
        assert_eq!(hint_counts(log), Some((3, 7, 2)));
        assert_eq!(hint_counts("processed 1 insns"), None);
    }
}
