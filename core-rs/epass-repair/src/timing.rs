//! What a load cost: every `BPF_PROG_LOAD` call the drivers make in this process, and the one-line summary the
//! drivers print under `--timing`.
//!
//! The record of a call is its wall clock (around the syscall only), the log level asked for, the errno, and
//! the kernel's own verification time and processed-instruction count when its statistics lines are in the log
//! (the drivers always ask for them: log level bit 4). [`line`] folds the records of a run into one
//! tab-separated `TIMING` line of `key=value` fields; nothing is printed unless a driver is asked to.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::vlog::{self, Stats};

/// One `BPF_PROG_LOAD` call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadRec {
    /// Wall clock around the syscall, microseconds.
    pub wall_us: u64,
    /// Log level asked for (without the statistics bit).
    pub level: u32,
    /// 0, or the errno of a failed call.
    pub errno: i32,
    /// The kernel's `verification time N usec`, when the log has it.
    pub verifier_us: Option<u64>,
    /// The kernel's `processed N insns`, when the log has it.
    pub processed: Option<u64>,
}

static LOAD_LOG: Mutex<Vec<LoadRec>> = Mutex::new(Vec::new());
static COMPILE_US: AtomicU64 = AtomicU64::new(0);

/// Add the time of one ePass compile call ([`crate::drive::compile`], successful or not).
pub fn note_compile(us: u64) {
    COMPILE_US.fetch_add(us, Ordering::Relaxed);
}

/// Total time of the compile calls so far, and start counting again.
pub fn take_compile_us() -> u64 {
    COMPILE_US.swap(0, Ordering::Relaxed)
}

/// The statistics lines at the end of a verifier log (level 1, 2 or statistics only). Reads at most the last
/// 4 KiB: the kernel prints them after everything else.
pub fn tail_stats(log: &str) -> Stats {
    let mut from = log.len().saturating_sub(4096);
    while !log.is_char_boundary(from) {
        from += 1;
    }
    let mut st = Stats::default();
    for l in log[from..].lines() {
        vlog::parse_stats(l, &mut st);
    }
    st
}

/// Record a finished load call (called by [`crate::drive::Obj`] for every call it makes).
pub fn note_load(level: u32, errno: i32, wall_us: u64, log: &str) {
    let st = tail_stats(log);
    if let Ok(mut l) = LOAD_LOG.lock() {
        l.push(LoadRec { wall_us, level, errno, verifier_us: st.verification_time_us, processed: st.processed });
    }
}

/// Take the records made so far and start a new list.
pub fn take_load_log() -> Vec<LoadRec> {
    LOAD_LOG.lock().map(|mut l| std::mem::take(&mut *l)).unwrap_or_default()
}

fn opt(v: Option<u64>) -> String {
    v.map_or("-".to_string(), |v| v.to_string())
}

/// What one driver run did, for [`line`].
pub struct Run<'a> {
    pub obj: &'a str,
    pub prog: &'a str,
    pub status: &'a str,
    /// Loads the repair loop counted as rounds (`epass-load`), when the driver has the notion.
    pub rounds: Option<usize>,
    /// Time in ePass compile calls ([`take_compile_us`]), microseconds.
    pub compile_us: u64,
    /// Wall clock of the whole run (compiles, planning and loads, not the opening of the object).
    pub total_us: u64,
    pub orig_insns: usize,
    pub out_insns: Option<usize>,
}

/// The `TIMING` line: `TIMING` then tab-separated `key=value` fields
///
/// `obj prog status rounds loads compile_us load_us verifier_us total_us processed orig_insns out_insns attempts`
///
/// `loads` counts every `BPF_PROG_LOAD` call of the run (the loop's own extra loads for a log of level 2 and
/// the retries after `ENOSPC` included), `load_us` and `verifier_us` sum the wall clock around the calls and the
/// kernel's verification times, `processed` is the kernel's count of the last accepted load (of the last load
/// when none was accepted), and `attempts` lists every call as `wall_us:level:errno:verifier_us:processed`
/// separated by commas. `-` stands for a value that does not exist.
pub fn line(r: &Run, recs: &[LoadRec]) -> String {
    let load_us: u64 = recs.iter().map(|x| x.wall_us).sum();
    let ver: Vec<u64> = recs.iter().filter_map(|x| x.verifier_us).collect();
    let last = recs.iter().rev().find(|x| x.errno == 0).or(recs.last());
    let attempts: Vec<String> = recs.iter().map(|x| format!("{}:{}:{}:{}:{}", x.wall_us, x.level, x.errno, opt(x.verifier_us), opt(x.processed))).collect();
    format!(
        "TIMING\tobj={}\tprog={}\tstatus={}\trounds={}\tloads={}\tcompile_us={}\tload_us={}\tverifier_us={}\ttotal_us={}\tprocessed={}\torig_insns={}\tout_insns={}\tattempts={}",
        r.obj,
        r.prog,
        r.status,
        r.rounds.map_or("-".to_string(), |v| v.to_string()),
        recs.len(),
        r.compile_us,
        load_us,
        if ver.is_empty() { "-".to_string() } else { ver.iter().sum::<u64>().to_string() },
        r.total_us,
        opt(last.and_then(|x| x.processed)),
        r.orig_insns,
        r.out_insns.map_or("-".to_string(), |v| v.to_string()),
        if attempts.is_empty() { "-".to_string() } else { attempts.join(",") }
    )
}
