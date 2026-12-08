//! Search driver: verifier work as the cost oracle.
//!
//! The verifier reports how much work a program cost it (`processed N insns`).
//! This module treats that number like code size: ePass applies a
//! semantics-preserving `forget` transformation to a chosen set of join-point
//! phis, the kernel loads the result, and the change is kept when the number
//! went down and the program still verifies.
//!
//! Candidates are the phis at join blocks (loop headers last), ordered by how
//! sure ePass is that the value is a scalar. Search, per placement (edge
//! first):
//!
//! 1. *try-all*: the group of provably-scalar, non-loop candidates in one load.
//!    If it verifies and the cost drops by at least `min_gain_pct`, keep it.
//!    While the rejection points at an instruction emitted by `forget` (a
//!    pointer that cannot take the idiom) that candidate is *peeled* and the
//!    group retried.
//! 2. otherwise *singles*: every candidate on its own (scalar group, then the
//!    other non-loop candidates, then loop headers) until the load budget is
//!    spent; a candidate that verifies and pays is a gain.
//! 3. *combine* the gains, best first, keeping each that still pays.
//! 4. *minimize* (budget permitting): delta-debug the kept set towards fewer
//!    sites while the cost stays within 2% of the best.
//!
//! Every trial (compile, load, verdict, statistics) is recorded. The budget is
//! counted in loads of distinct bytecode (a program that compiles to bytes
//! already tried is answered from the cache), plus an optional wall-clock cap.
//! The kernel decides everything; the driver never asserts that a program is
//! safe.

use std::collections::HashMap;
use std::time::Instant;

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input};
use epass_core::facts::Facts;
use epass_core::passes::flip;
use epass_core::passes::forget::{self, Candidate};
use epass_core::pm::{PassCx, Pipeline, Policy};
use epass_core::{Ctx, Heap, Limits};
use epass_std::StdHost;

use crate::drive::{compile, open, Config, Obj};
use crate::vlog;

pub use epass_core::passes::forget::Candidate as Cand;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Edge,
    Merge,
}

impl Place {
    fn letter(self) -> &'static str {
        match self {
            Place::Edge => "e",
            Place::Merge => "m",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Place::Edge => "edge",
            Place::Merge => "merge",
        }
    }
}

#[derive(Clone, Debug)]
pub struct TuneConfig {
    pub obj: String,
    pub prog: Option<String>,
    pub prog_type: Option<String>,
    pub gopt: String,
    /// Applied to every compile (default `!phi`).
    pub base_popt: String,
    /// Maximum number of loads of distinct bytecode.
    pub budget: u32,
    /// Wall-clock cap for the whole search (0 = none).
    pub max_secs: u64,
    pub places: Vec<Place>,
    /// Also try loop-header phis (group tried after the others).
    pub loops: bool,
    pub minimize: bool,
    /// A change counts as a gain when it lowers the cost by this many percent.
    pub min_gain_pct: u64,
    pub verbose: bool,
    /// Loads for the branch-flip search after the forget search (0 = no flip search).
    pub flip_budget: u32,
    /// Skip the forget search (flips only).
    pub no_forget: bool,
}

impl Default for TuneConfig {
    fn default() -> Self {
        TuneConfig {
            obj: String::new(),
            prog: None,
            prog_type: None,
            gopt: String::new(),
            base_popt: "!phi".into(),
            budget: 200,
            max_secs: 0,
            places: vec![Place::Edge, Place::Merge],
            loops: true,
            minimize: true,
            min_gain_pct: 2,
            verbose: false,
            flip_budget: 0,
            no_forget: false,
        }
    }
}

/// One compile + load.
#[derive(Clone, Debug, Default)]
pub struct Trial {
    pub n: u32,
    pub phase: String,
    pub place: String,
    pub ndirs: usize,
    pub out_insns: usize,
    /// Output slots emitted by `forget`.
    pub tagged: usize,
    pub compiled: bool,
    pub accepted: bool,
    pub errno: i32,
    pub processed: Option<u64>,
    pub total_states: Option<u64>,
    pub peak_states: Option<u64>,
    pub max_spi: Option<u64>,
    pub vtime_us: Option<u64>,
    pub compile_us: u64,
    pub load_us: u64,
    pub cached: bool,
    pub msg: String,
    pub note: String,
}

impl Trial {
    pub fn tsv_header() -> &'static str {
        "n\tphase\tplace\tndirs\tout_insns\ttagged\tcompiled\taccepted\terrno\tprocessed\ttotal_states\tpeak_states\tmax_states_per_insn\tvtime_us\tcompile_us\tload_us\tcached\tmsg\tnote"
    }
    pub fn tsv(&self) -> String {
        let o = |v: Option<u64>| v.map_or("-".to_string(), |x| x.to_string());
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.n,
            self.phase,
            self.place,
            self.ndirs,
            self.out_insns,
            self.tagged,
            u8::from(self.compiled),
            u8::from(self.accepted),
            self.errno,
            o(self.processed),
            o(self.total_states),
            o(self.peak_states),
            o(self.max_spi),
            o(self.vtime_us),
            self.compile_us,
            self.load_us,
            u8::from(self.cached),
            self.msg.replace(['\t', '\n'], " "),
            self.note.replace(['\t', '\n'], " ")
        )
    }
}

/// Result of one evaluation (internal).
#[derive(Clone, Debug)]
struct Eval {
    trial: Trial,
    insns: Vec<BpfInsn>,
    /// Candidate index blamed by the verifier, when the rejection is at a
    /// `forget` instruction.
    culprit: Option<usize>,
}

impl Eval {
    fn cost(&self) -> u64 {
        if self.trial.accepted {
            self.trial.processed.unwrap_or(u64::MAX - 1)
        } else {
            u64::MAX
        }
    }
}

/// What the search kept.
#[derive(Clone, Debug, Default)]
pub struct Best {
    pub place: Option<Place>,
    /// Indices into `TuneReport::cands`.
    pub set: Vec<usize>,
    /// Flipped branches (bytecode indices).
    pub flips: Vec<u32>,
    pub popt: String,
    pub trial: Trial,
    pub insns: Vec<BpfInsn>,
}

#[derive(Clone, Debug, Default)]
pub struct TuneReport {
    pub orig_insns: usize,
    pub prog_type: String,
    pub sec: String,
    pub orig: Trial,
    pub baseline: Option<Trial>,
    pub baseline_insns: Vec<BpfInsn>,
    pub baseline_error: Option<String>,
    pub cands: Vec<Candidate>,
    /// Flippable branches (bytecode index of the jump).
    pub flip_cands: Vec<u32>,
    pub trials: Vec<Trial>,
    pub best: Best,
    /// Candidates probed on their own.
    pub probed: usize,
    /// No room for the stack slot: the `rand` idiom was used.
    pub stack_full: bool,
    /// Loads of distinct bytecode used by the search (not counting orig/baseline).
    pub loads: u32,
    pub wall_us: u64,
    /// The part of `wall_us` that went into opening the object (maps, BTF, relocation).
    pub open_us: u64,
    pub compile_us: u64,
    pub load_us: u64,
    pub stopped: String,
}

impl TuneReport {
    /// `processed` of the best accepted program (baseline when nothing better).
    pub fn best_cost(&self) -> Option<u64> {
        if self.best.place.is_some() {
            self.best.trial.processed
        } else {
            self.baseline.as_ref().filter(|b| b.accepted).and_then(|b| b.processed)
        }
    }
}

/// Phis the `forget` pass may take, after the optimising passes of `base_popt`. A program with subprograms is
/// enumerated function by function, in program order, lifted and optimised exactly as the compile of the same
/// request (`driver::visit_functions`); the directives of every function are qualified with `@START` (see
/// `popt_for`).
pub fn list_candidates(insns: &[BpfInsn], facts: &dyn Facts, gopt: &str, base_popt: &str) -> Result<Vec<Candidate>, String> {
    let mut out: Vec<Candidate> = Vec::new();
    visit(insns, facts, gopt, base_popt, &mut |_, _, f, cx| {
        out.extend_from_slice(forget::candidates(f, cx)?.as_slice());
        Ok(())
    })?;
    Ok(out)
}

/// Run `base_popt` over every function of `insns` as a compile with `facts` and `gopt` does (see
/// `driver::visit_functions`).
fn visit(
    insns: &[BpfInsn],
    facts: &dyn Facts,
    gopt: &str,
    base_popt: &str,
    each: &mut dyn for<'h> FnMut(usize, u32, &epass_core::ir::Function<'h>, &PassCx<'_, 'h>) -> epass_core::Result<()>,
) -> Result<(), String> {
    let host = StdHost::new();
    let heap = Heap::new(&host, Limits::USERSPACE.max_bytes);
    let g = Gopt::parse(gopt).map_err(|e| format!("gopt: {e}"))?;
    let ctx = Ctx::new(&heap, Limits::USERSPACE, g.level).map_err(|e| e.to_string())?;
    let policy = Policy::permissive(&heap);
    let pipeline = Pipeline::build(&policy, base_popt, &heap).map_err(|e| e.to_string())?;
    let req = driver::Request { input: Input::Bytecode(insns), gopt: g, popt: base_popt, requested: true, func_starts: &[] };
    driver::visit_functions(&ctx, facts, &policy, &pipeline, &req, &mut |k, start, f, cx| each(k, start, f, cx)).map_err(|e| e.to_string())
}

/// The error line of a rejected load (state dumps after it are skipped).
pub fn headline(msgs: &[String]) -> String {
    msgs.iter()
        .find(|m| !m.starts_with("cur state") && !m.starts_with("old state") && !m.starts_with("processed") && !m.trim().is_empty())
        .or(msgs.last())
        .cloned()
        .unwrap_or_default()
}

/// Conditional branches the `flip` pass may invert: `(first slot of the function, bytecode index of the jump
/// inside the function)`, functions in program order.
pub fn list_flips(insns: &[BpfInsn], facts: &dyn Facts, gopt: &str, base_popt: &str) -> Result<Vec<(u32, u32)>, String> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    visit(insns, facts, gopt, base_popt, &mut |_, start, f, cx| {
        out.extend(flip::candidates(f, cx)?.iter().map(|&(a, _)| (start, a)));
        Ok(())
    })?;
    Ok(out)
}

fn subprog_starts_of(insns: &[BpfInsn]) -> Vec<u32> {
    crate::drive::subprog_starts(insns)
}

/// `(first index, count)` of the entries of `funcs` (sorted by function) that belong to function `f`.
fn span_of(funcs: &[u32], f: u32) -> (usize, usize) {
    let first = funcs.iter().position(|&x| x == f).unwrap_or(0);
    let n = funcs.iter().filter(|&&x| x == f).count();
    (first, n)
}

/// Directive items `set:HEX[:...]@FUNC`, one per function that has a member of `set`.
fn qualified_masks(funcs: &[u32], set: &[usize], tail: &str) -> String {
    let mut fs: Vec<u32> = set.iter().filter_map(|&i| funcs.get(i).copied()).collect();
    fs.sort_unstable();
    fs.dedup();
    let mut items: Vec<String> = Vec::new();
    for f in fs {
        let (first, n) = span_of(funcs, f);
        let local: Vec<usize> = set.iter().filter(|&&i| funcs.get(i) == Some(&f)).map(|&i| i - first).collect();
        items.push(format!("set:{}{}@{}", hexmask(n, &local), tail, f));
    }
    items.join(";")
}

fn fnv(insns: &[BpfInsn]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for i in insns {
        for b in i.to_u64().to_le_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

fn hexmask(n: usize, set: &[usize]) -> String {
    let mut nib = vec![0u8; n.div_ceil(4).max(1)];
    for &i in set {
        if let Some(x) = nib.get_mut(i / 4) {
            *x |= 1 << (i % 4);
        }
    }
    nib.iter().map(|&x| char::from_digit(u32::from(x), 16).unwrap_or('0')).collect()
}

struct Tuner<'a> {
    cfg: &'a TuneConfig,
    o: Obj,
    cands: Vec<Candidate>,
    baseline: Vec<BpfInsn>,
    cache: HashMap<u64, Trial>,
    trials: Vec<Trial>,
    /// Candidates the verifier rejected on their own (never retried).
    bad: Vec<bool>,
    /// Candidates probed on their own.
    probed: Vec<bool>,
    /// Idiom mode letter of the directives: `a` (auto), or `r` (rand) once a compile ran out of frame.
    mode_letter: &'static str,
    /// The frame had no room for the slot (the `rand` idiom is used instead).
    stack_full: bool,
    /// Flip candidates (bytecode indices) and the flips of the evaluation in progress.
    flips: Vec<u32>,
    /// First slot of the function each flip candidate is in (parallel to `flips`; `flips` holds program-wide
    /// slots, i.e. function start plus the index inside the function).
    flip_funcs: Vec<u32>,
    cur_flips: Vec<usize>,
    loads: u32,
    compile_us: u64,
    load_us: u64,
    t0: Instant,
    stop_reason: String,
    /// Loads allowed in the current phase (absolute counter value).
    load_cap: u32,
}

impl Tuner<'_> {
    fn out_of_budget(&mut self) -> bool {
        if self.loads >= self.load_cap.min(self.cfg.budget) {
            if self.stop_reason.is_empty() {
                self.stop_reason = "load budget".into();
            }
            return true;
        }
        if self.cfg.max_secs > 0 && self.t0.elapsed().as_secs() >= self.cfg.max_secs {
            self.stop_reason = "time cap".into();
            return true;
        }
        false
    }

    fn record(&mut self, mut t: Trial) -> Trial {
        t.n = self.trials.len() as u32;
        if self.cfg.verbose {
            eprintln!(
                "[{:>3}] {:<8} {:<5} dirs={:<5} insns={:<6} acc={} processed={} peak={} {}",
                t.n,
                t.phase,
                t.place,
                t.ndirs,
                t.out_insns,
                u8::from(t.accepted),
                t.processed.map_or("-".to_string(), |v| v.to_string()),
                t.peak_states.map_or("-".to_string(), |v| v.to_string()),
                t.msg
            );
        }
        self.trials.push(t.clone());
        t
    }

    /// Statistics-only load of `insns`.
    fn load_stats(&mut self, insns: &[BpfInsn]) -> Trial {
        let lr = self.o.load_sized(insns, 0, 1 << 20);
        self.load_us += lr.wall_us;
        let p = vlog::parse(&lr.log);
        let msg = headline(&p.msgs);
        Trial {
            accepted: lr.fd.is_some(),
            errno: lr.errno,
            processed: p.stats.processed,
            total_states: p.stats.total_states,
            peak_states: p.stats.peak_states,
            max_spi: p.stats.max_states_per_insn,
            vtime_us: p.stats.verification_time_us,
            load_us: lr.wall_us,
            msg: if lr.fd.is_some() { String::new() } else { msg },
            compiled: true,
            out_insns: insns.len(),
            ..Default::default()
        }
    }

    /// Which `forget` instruction (candidate index) does a rejection of `insns` point at?
    fn blame(&mut self, insns: &[BpfInsn], origins: &[u32], set: &[usize], select: bool) -> Option<usize> {
        let lr = self.o.load_sized(insns, 1, 16 << 20);
        self.load_us += lr.wall_us;
        let p = vlog::parse(&lr.log);
        let j = p.fail_insn? as usize;
        let o = *origins.get(j)?;
        if !forget::is_forget_origin(o) {
            return None;
        }
        let mut k = forget::directive_of(o) as usize;
        // Programs with subprograms: the compiler added the first slot of the function to the tag; the tag
        // is the candidate index inside that function.
        let in_starts = subprog_starts_of(&self.o.insns);
        if in_starts.len() > 1 {
            let out_starts = subprog_starts_of(insns);
            if out_starts.len() != in_starts.len() {
                return None;
            }
            let fi = out_starts.iter().rposition(|&s| s as usize <= j)?;
            let fstart = *in_starts.get(fi)?;
            k = k.checked_sub(fstart as usize)?;
            let funcs: Vec<u32> = self.cands.iter().map(|c| c.func).collect();
            let (first, n) = span_of(&funcs, fstart);
            if k >= n {
                return None;
            }
            k += first;
        }
        if select {
            // Tag is the candidate index.
            Some(k)
        } else {
            set.get(k).copied()
        }
    }

    fn popt_for(&self, set: &[usize], place: Place) -> String {
        let mut parts: Vec<String> = Vec::new();
        if !self.cfg.base_popt.is_empty() {
            parts.push(self.cfg.base_popt.clone());
        }
        if !set.is_empty() {
            let funcs: Vec<u32> = self.cands.iter().map(|c| c.func).collect();
            parts.push(format!("forget({})", qualified_masks(&funcs, set, &format!(":{}:{}", self.mode_letter, place.letter()))));
        }
        if !self.cur_flips.is_empty() {
            parts.push(format!("flip({})", qualified_masks(&self.flip_funcs, &self.cur_flips, "")));
        }
        parts.join(",")
    }

    fn eval(&mut self, set: &[usize], place: Place, phase: &str) -> Eval {
        let popt = self.popt_for(set, place);
        let mut t = Trial { phase: phase.into(), place: place.name().into(), ndirs: set.len(), ..Default::default() };
        if !self.cur_flips.is_empty() {
            t.note = format!("flips={}", self.cur_flips.len());
        }
        let c = match compile(&self.o.insns, &self.o.facts, &self.cfg.gopt, &popt) {
            Ok(c) => c,
            Err(e) => {
                // A full frame has no room for the 8-byte slot: use the helper-supplied `u` instead.
                if e.contains("no stack space") && self.mode_letter == "a" && !set.is_empty() {
                    self.mode_letter = "r";
                    self.stack_full = true;
                    return self.eval(set, place, phase);
                }
                t.msg = format!("compile: {}", e.lines().next().unwrap_or(""));
                let t = self.record(t);
                return Eval { trial: t, insns: Vec::new(), culprit: None };
            }
        };
        self.compile_us += c.us;
        t.compiled = true;
        t.compile_us = c.us;
        t.out_insns = c.insns.len();
        t.tagged = c.origins.iter().filter(|&&o| forget::is_forget_origin(o)).count();
        let key = fnv(&c.insns);
        if let Some(prev) = self.cache.get(&key) {
            let mut t2 = prev.clone();
            t2.phase = phase.into();
            t2.place = place.name().into();
            t2.ndirs = set.len();
            t2.cached = true;
            t2.compile_us = c.us;
            t2.load_us = 0;
            let t2 = self.record(t2);
            return Eval { trial: t2, insns: c.insns, culprit: None };
        }
        self.loads += 1;
        let l = self.load_stats(&c.insns);
        t.accepted = l.accepted;
        t.errno = l.errno;
        t.processed = l.processed;
        t.total_states = l.total_states;
        t.peak_states = l.peak_states;
        t.max_spi = l.max_spi;
        t.vtime_us = l.vtime_us;
        t.load_us = l.load_us;
        t.msg = l.msg;
        let mut culprit = None;
        if !t.accepted && t.processed.is_some_and(|p| p < 1_000_000) && t.errno != 7 {
            culprit = self.blame(&c.insns, &c.origins, set, true);
            if let Some(k) = culprit {
                t.note = format!("culprit candidate {k} (at {} r{})", self.cands[k].at, self.cands[k].reg);
            }
        }
        self.cache.insert(key, t.clone());
        let t = self.record(t);
        Eval { trial: t, insns: c.insns, culprit }
    }

    fn gains(&self, new: u64, best: u64) -> bool {
        if new == u64::MAX {
            return false;
        }
        best == u64::MAX || new.saturating_mul(100) <= best.saturating_mul(100 - self.cfg.min_gain_pct.min(99))
    }

    /// One load of the whole `group` (on top of `set`); peel candidates the verifier blames.
    fn try_all(&mut self, set: &mut Vec<usize>, best: &mut u64, best_eval: &mut Option<Eval>, group: &[usize], place: Place) {
        let mut group: Vec<usize> = group.iter().copied().filter(|&i| !self.bad[i] && !set.contains(&i)).collect();
        let mut peels = 0;
        while !group.is_empty() && !self.out_of_budget() {
            let mut cand: Vec<usize> = set.iter().chain(group.iter()).copied().collect();
            cand.sort_unstable();
            let ev = self.eval(&cand, place, "all");
            if self.gains(ev.cost(), *best) {
                *best = ev.cost();
                *set = cand;
                *best_eval = Some(ev);
                return;
            }
            match ev.culprit {
                // Rejected at a forget instruction: that candidate cannot take the idiom.
                Some(k) if peels < 12 && group.contains(&k) => {
                    peels += 1;
                    self.bad[k] = true;
                    group.retain(|&i| i != k);
                }
                _ => return,
            }
        }
    }

    /// Probe every candidate of `order` alone; returns `(cost, candidate)` of the ones that pay.
    fn singles(&mut self, order: &[usize], place: Place, base: u64) -> Vec<(u64, usize)> {
        let mut gains = Vec::new();
        for &c in order {
            if self.bad[c] {
                continue;
            }
            if self.out_of_budget() {
                break;
            }
            self.probed[c] = true;
            let ev = self.eval(&[c], place, "single");
            if self.gains(ev.cost(), base) {
                gains.push((ev.cost(), c));
            } else if let Some(k) = ev.culprit {
                self.bad[k] = true;
            }
        }
        gains
    }

    /// Add `gains` (best first) to `set` while each addition still pays.
    fn combine(&mut self, set: &mut Vec<usize>, best: &mut u64, best_eval: &mut Option<Eval>, mut gains: Vec<(u64, usize)>, place: Place) {
        gains.sort_unstable();
        for (cost, c) in gains.into_iter().take(24) {
            if set.contains(&c) {
                continue;
            }
            if set.is_empty() {
                // The single already measured is the incumbent: re-evaluate (cached, no load).
                let ev = self.eval(&[c], place, "combine");
                *best = ev.cost().min(cost);
                *best_eval = Some(ev);
                set.push(c);
                continue;
            }
            if self.out_of_budget() {
                break;
            }
            let mut cand = set.clone();
            cand.push(c);
            cand.sort_unstable();
            let ev = self.eval(&cand, place, "combine");
            if self.gains(ev.cost(), *best) {
                *best = ev.cost();
                *set = cand;
                *best_eval = Some(ev);
            }
        }
    }

    /// Flip search on top of `set` (which stays fixed): all flips; if that pays, coordinate descent
    /// (toggle one branch at a time, keep what lowers the cost by 1% or more); otherwise singles,
    /// then combine the ones that pay.
    fn flip_search(&mut self, set: &[usize], place: Place, base: u64, kept: &mut Vec<usize>, best: &mut u64, best_eval: &mut Option<Eval>) {
        let n = self.flips.len();
        if n == 0 {
            return;
        }
        let all: Vec<usize> = (0..n).collect();
        self.cur_flips = all.clone();
        let ev = self.eval(set, place, "flip-all");
        if self.gains(ev.cost(), base) {
            *best = ev.cost();
            *kept = all;
            *best_eval = Some(ev);
            // Block coordinate descent from "everything flipped": un-flip (toggle) blocks of branches,
            // coarse to fine, keeping a toggle that lowers the cost by 1% or more.
            let mut sizes: Vec<usize> = Vec::new();
            let mut sz = n.div_ceil(8).max(1);
            loop {
                if sizes.last() != Some(&sz) {
                    sizes.push(sz);
                }
                if sz == 1 {
                    break;
                }
                sz = (sz / 4).max(1);
            }
            'outer: for &sz in &sizes {
                let mut lo = 0;
                while lo < n {
                    if self.out_of_budget() {
                        break 'outer;
                    }
                    let hi = (lo + sz).min(n);
                    let mut cand: Vec<usize> = kept.iter().copied().filter(|&c| c < lo || c >= hi).collect();
                    cand.extend((lo..hi).filter(|c| !kept.contains(c)));
                    cand.sort_unstable();
                    lo = hi;
                    if cand.is_empty() {
                        continue;
                    }
                    self.cur_flips = cand.clone();
                    let ev = self.eval(set, place, "flip-descent");
                    if ev.trial.accepted && ev.cost().saturating_mul(100) <= best.saturating_mul(99) {
                        *best = ev.cost();
                        *kept = cand;
                        *best_eval = Some(ev);
                    }
                }
            }
            self.cur_flips = kept.clone();
            return;
        }
        let mut gains: Vec<(u64, usize)> = Vec::new();
        for c in 0..n {
            if self.out_of_budget() {
                break;
            }
            self.cur_flips = vec![c];
            let ev = self.eval(set, place, "flip-single");
            if self.gains(ev.cost(), base) {
                gains.push((ev.cost(), c));
            }
        }
        gains.sort_unstable();
        let mut cur: Vec<usize> = Vec::new();
        for (cost, c) in gains.into_iter().take(24) {
            if cur.is_empty() {
                cur.push(c);
                self.cur_flips = cur.clone();
                let ev = self.eval(set, place, "flip-combine");
                *best = ev.cost().min(cost);
                *best_eval = Some(ev);
                continue;
            }
            if self.out_of_budget() {
                break;
            }
            let mut cand = cur.clone();
            cand.push(c);
            cand.sort_unstable();
            self.cur_flips = cand.clone();
            let ev = self.eval(set, place, "flip-combine");
            if self.gains(ev.cost(), *best) {
                *best = ev.cost();
                cur = cand;
                *best_eval = Some(ev);
            }
        }
        *kept = cur;
        self.cur_flips = kept.clone();
    }

    /// Delta-debug `set` towards fewer sites while the cost stays within 2% of `best`.
    fn minimize(&mut self, set: &mut Vec<usize>, best: &mut u64, best_eval: &mut Option<Eval>, place: Place) {
        let limit = best.saturating_add(*best / 50);
        let mut n = 2usize;
        while set.len() >= 2 && !self.out_of_budget() {
            let chunk = set.len().div_ceil(n);
            let mut found: Option<(Vec<usize>, Eval)> = None;
            for i in 0..n {
                let lo = i * chunk;
                if lo >= set.len() {
                    break;
                }
                let hi = ((i + 1) * chunk).min(set.len());
                let rest: Vec<usize> = set.iter().enumerate().filter(|(k, _)| *k < lo || *k >= hi).map(|(_, &v)| v).collect();
                if rest.is_empty() {
                    continue;
                }
                if self.out_of_budget() {
                    return;
                }
                let ev = self.eval(&rest, place, "minimize");
                if ev.trial.accepted && ev.cost() <= limit {
                    found = Some((rest, ev));
                    break;
                }
            }
            let reduced = found.is_some();
            if let Some((rest, ev)) = found {
                if ev.cost() < *best {
                    *best = ev.cost();
                }
                *set = rest;
                *best_eval = Some(ev);
                n = (n - 1).max(2);
            }
            if !reduced {
                if n >= set.len() {
                    break;
                }
                n = (n * 2).min(set.len());
            }
        }
    }
}

/// Run the whole search on one program.
pub fn tune(cfg: &TuneConfig) -> Result<TuneReport, String> {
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
    let mut rep = TuneReport { orig_insns: o.insns.len(), sec: o.sec.clone(), open_us: t0.elapsed().as_micros() as u64, ..Default::default() };
    let mut tu = Tuner {
        cfg,
        cands: Vec::new(),
        baseline: Vec::new(),
        cache: HashMap::new(),
        trials: Vec::new(),
        bad: Vec::new(),
        probed: Vec::new(),
        mode_letter: "a",
        stack_full: false,
        flips: Vec::new(),
        flip_funcs: Vec::new(),
        cur_flips: Vec::new(),
        loads: 0,
        compile_us: 0,
        load_us: 0,
        t0,
        stop_reason: String::new(),
        load_cap: u32::MAX,
        o,
    };
    // The original object.
    let orig_insns = tu.o.insns.clone();
    let mut ot = tu.load_stats(&orig_insns);
    if !ot.accepted && ot.msg.contains("prog BTF") && tu.o.func_type_id > 0 {
        tu.o.use_btf = true;
        ot = tu.load_stats(&orig_insns);
        ot.note = "loaded with prog BTF + func_info".into();
    }
    ot.phase = "orig".into();
    ot.out_insns = orig_insns.len();
    rep.orig = ot.clone();
    tu.record(ot);
    // ePass without forgetting: the baseline every gain is measured against.
    let base = match compile(&tu.o.insns, &tu.o.facts, &cfg.gopt, &cfg.base_popt) {
        Ok(c) => c,
        Err(e) => {
            rep.baseline_error = Some(e.lines().next().unwrap_or("").to_string());
            rep.wall_us = t0.elapsed().as_micros() as u64;
            rep.trials = tu.trials;
            return Ok(rep);
        }
    };
    tu.baseline = base.insns.clone();
    let mut bt = tu.load_stats(&base.insns);
    bt.phase = "baseline".into();
    bt.compile_us = base.us;
    tu.cache.insert(fnv(&base.insns), bt.clone());
    rep.baseline = Some(bt.clone());
    rep.baseline_insns = base.insns.clone();
    tu.record(bt.clone());
    // Candidates.
    match list_candidates(&tu.o.insns, &tu.o.facts, &cfg.gopt, &cfg.base_popt) {
        Ok(c) => tu.cands = c,
        Err(e) => {
            rep.baseline_error = Some(format!("candidates: {e}"));
        }
    }
    tu.bad = vec![false; tu.cands.len()];
    tu.probed = vec![false; tu.cands.len()];
    rep.cands = tu.cands.clone();
    let base_cost = if bt.accepted { bt.processed.unwrap_or(u64::MAX - 1) } else { u64::MAX };
    // Candidate groups in search order: provably scalar first, then the rest, loop headers last.
    let idx_where = |f: &dyn Fn(&Candidate) -> bool| -> Vec<usize> { (0..tu.cands.len()).filter(|&i| f(&tu.cands[i])).collect() };
    let mut group_a = idx_where(&|c| !c.loop_header && c.scalar);
    group_a.sort_by_key(|&i| (!tu.cands[i].fits32, std::cmp::Reverse(tu.cands[i].const_inputs), i));
    let group_b = idx_where(&|c| !c.loop_header && !c.scalar);
    let group_c = idx_where(&|c| c.loop_header);
    let mut order_all: Vec<usize> = group_a.iter().chain(group_b.iter()).copied().collect();
    if cfg.loops {
        order_all.extend(group_c.iter().copied());
    }
    // (place, set, cost, eval)
    let mut results: Vec<(Place, Vec<usize>, u64, Option<Eval>)> = Vec::new();
    let nplaces = cfg.places.len().max(1) as u32;
    for (pi, &place) in cfg.places.iter().enumerate() {
        if order_all.is_empty() || cfg.no_forget {
            break;
        }
        // Share the budget between placements; unused loads roll over. Later placements
        // only re-probe the provably-scalar group.
        let share = if pi + 1 == nplaces as usize { cfg.budget.saturating_sub(tu.loads) } else { (cfg.budget.saturating_sub(tu.loads) * 2) / 3 };
        tu.load_cap = tu.loads + share;
        tu.stop_reason.clear();
        let mut set: Vec<usize> = Vec::new();
        let mut best = base_cost;
        let mut best_eval: Option<Eval> = None;
        // 1. try-all on the scalar group.
        if !group_a.is_empty() {
            tu.try_all(&mut set, &mut best, &mut best_eval, &group_a, place);
        }
        // 2./3. singles then combine: everything when the scalar group did not pay, the rest
        // (unclassified candidates and loop headers) on top of it when it did.
        {
            let order: Vec<usize> = if pi > 0 {
                if best_eval.is_some() { Vec::new() } else { group_a.clone() }
            } else if best_eval.is_some() {
                order_all.iter().copied().filter(|i| !group_a.contains(i)).collect()
            } else {
                order_all.clone()
            };
            let gains = tu.singles(&order, place, base_cost);
            tu.combine(&mut set, &mut best, &mut best_eval, gains, place);
        }
        if cfg.minimize && best_eval.is_some() {
            tu.load_cap = tu.loads + (share / 3).max(4);
            tu.minimize(&mut set, &mut best, &mut best_eval, place);
        }
        results.push((place, set, best, best_eval));
    }
    // Pick the best placement (lowest cost, then fewest sites).
    let mut pick: Option<usize> = None;
    for (k, r) in results.iter().enumerate() {
        if r.3.is_none() {
            continue;
        }
        let better = match pick {
            None => true,
            Some(j) => (r.2, r.1.len()) < (results[j].2, results[j].1.len()),
        };
        if better {
            pick = Some(k);
        }
    }
    if let Some(k) = pick {
        let (place, set, _, ev) = results.swap_remove(k);
        if let Some(ev) = ev {
            rep.best = Best { place: Some(place), popt: tu.popt_for(&set, place), set, flips: Vec::new(), trial: ev.trial, insns: ev.insns };
        }
    }
    // Branch flips on top of the best forget set (or on the baseline).
    if cfg.flip_budget > 0 && (bt.accepted || rep.best.place.is_some() || base_cost == u64::MAX) {
        if let Ok(fl) = list_flips(&tu.o.insns, &tu.o.facts, &cfg.gopt, &cfg.base_popt) {
            tu.flips = fl.iter().map(|&(f, a)| f + a).collect();
            tu.flip_funcs = fl.iter().map(|&(f, _)| f).collect();
        }
        rep.flip_cands = tu.flips.clone();
        let (place, set, start) = match rep.best.place {
            Some(p) => (p, rep.best.set.clone(), rep.best.trial.processed.unwrap_or(base_cost)),
            None => (Place::Edge, Vec::new(), base_cost),
        };
        tu.load_cap = tu.loads + cfg.flip_budget;
        tu.stop_reason.clear();
        let mut kept: Vec<usize> = Vec::new();
        let mut best = start;
        let mut best_eval: Option<Eval> = None;
        tu.flip_search(&set, place, start, &mut kept, &mut best, &mut best_eval);
        if let Some(ev) = best_eval {
            if !kept.is_empty() && ev.trial.accepted {
                tu.cur_flips = kept.clone();
                rep.best = Best {
                    place: Some(place),
                    popt: tu.popt_for(&set, place),
                    set,
                    flips: kept.iter().map(|&i| tu.flips[i]).collect(),
                    trial: ev.trial,
                    insns: ev.insns,
                };
            }
        }
    }
    if tu.stop_reason.is_empty() {
        tu.stop_reason = if order_all.is_empty() { "no candidates".into() } else { "search exhausted".into() };
    }
    rep.stopped = tu.stop_reason.clone();
    rep.probed = tu.probed.iter().filter(|&&p| p).count();
    rep.stack_full = tu.stack_full;
    rep.loads = tu.loads;
    rep.compile_us = tu.compile_us;
    rep.load_us = tu.load_us;
    rep.wall_us = t0.elapsed().as_micros() as u64;
    rep.trials = tu.trials;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hexmask_digit_j_covers_candidates_4j_to_4j_plus_3() {
        assert_eq!(hexmask(8, &[0, 3]), "90");
        assert_eq!(hexmask(8, &[4]), "01");
        assert_eq!(hexmask(5, &[4]), "01");
        assert_eq!(hexmask(0, &[]), "0");
        assert_eq!(hexmask(12, &[1, 11]), "208");
    }

    #[test]
    fn headline_skips_state_dumps() {
        let m = vec![
            "infinite loop detected at insn 26".to_string(),
            "cur state: R1=scalar()".to_string(),
            "old state: R1=scalar()".to_string(),
        ];
        assert_eq!(headline(&m), "infinite loop detected at insn 26");
        assert_eq!(headline(&[]), "");
    }

    #[test]
    fn fnv_distinguishes_programs() {
        let a = [BpfInsn::new(0xb7, 0, 0, 0, 1)];
        let b = [BpfInsn::new(0xb7, 0, 0, 0, 2)];
        assert_ne!(fnv(&a), fnv(&b));
        assert_eq!(fnv(&a), fnv(&a));
    }
}
