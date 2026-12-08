//! `epass-tune`: search for `forget` sites that lower the verifier's work on one program.
//!
//! ```text
//! epass-tune [-p PROG] [-t TYPE] [-b BUDGET] [-s MAXSECS] [--places edge,merge] [--no-loops] [--no-min]
//!            [--gain PCT] [-P BASE_POPT] [-g GOPT] [--dump DIR/PREFIX] [--diff] [--list] [--popt POPT] [--timing] [-v] obj.o
//! epass-tune --records [-p PROG] [-b BUDGET] [-s MAXSECS] [--no-loops] [--no-min] [--gain PCT] [-P BASE_POPT]
//!            [--all-candidates] [--write-hints OUT.o] [--hints-blob FILE] [--timing] [-v] obj.o
//! epass-tune --show-hints obj.o
//! epass-tune --run-hints [-p PROG] [--diff] obj.o
//! epass-tune --set-hints RECORDS.txt [--write-hints OUT.o] [--hints-blob FILE] obj.o
//! ```
//! Output lines on stdout: `SUMMARY`, `TRIAL` (one per compile+load), `CAND` (with `--list`), `DIFF`, `HINT` (one
//! per record kept by `--records`, and the lines of `--show-hints`), and with `--timing` one `TIMING` line right
//! after `SUMMARY` (`epass_repair::timing`): every `BPF_PROG_LOAD` call of the search with its wall clock.
//!
//! `--records` searches over verifier hint records on the unmodified program (see `epass_repair::rtune`); it needs
//! a kernel with the hint channel and exits with status 3 (and says why) on one without, and with status 4 when the
//! kernel refuses the original program before the verifier runs (nothing to search). `--write-hints` writes a copy
//! of the object whose `.epass.hints` section holds the program's records (the records of other programs already in
//! the section are kept; a program for which nothing pays loses its records). `--hints-blob` writes the section's
//! bytes for `llvm-objcopy --add-section .epass.hints=FILE`. `--all-candidates` skips the search and makes every
//! candidate a full-range record (a test of where records land; nothing is loaded). `--run-hints` loads the program without and with its records from the section (placed as libbpf places them; with
//! `--diff` both are test-run on the differential inputs). `--show-hints` prints a section, `--set-hints` replaces it
//! with records in the text form `--show-hints` prints (an empty file removes the section); neither loads anything.

use epass_repair::difftest;
use epass_repair::drive::{open, Config};
use epass_repair::hints;
use epass_repair::rtune::{all_records, place_records, tune_records, RecError};
use epass_repair::timing::{self, Run};
use epass_repair::tune::{list_candidates, tune, Place, Trial, TuneConfig};

fn usage() -> ! {
    eprintln!("usage: epass-tune [-p PROG] [-t TYPE] [-b BUDGET] [-s MAXSECS] [--places edge,merge] [--no-loops] [--no-min] [--gain PCT] [-P BASE_POPT] [-g GOPT] [--dump PREFIX] [--diff] [--list] [--popt POPT] [--timing] [-v] obj.o");
    eprintln!("       epass-tune --records [-p PROG] [-b BUDGET] [-s MAXSECS] [--no-loops] [--no-min] [--gain PCT] [-P BASE_POPT] [--all-candidates] [--write-hints OUT.o] [--hints-blob FILE] [--timing] [-v] obj.o");
    eprintln!("       epass-tune --show-hints obj.o | --run-hints [-p PROG] [--diff] obj.o | --set-hints RECORDS.txt [--write-hints OUT.o] [--hints-blob FILE] obj.o");
    std::process::exit(2);
}

fn bytes(i: &[epass_core::bpf::BpfInsn]) -> Vec<u8> {
    i.iter().flat_map(|x| x.to_u64().to_le_bytes()).collect()
}

fn opt(v: Option<u64>) -> String {
    v.map_or("-".into(), |x| x.to_string())
}

fn main() {
    let mut cfg = TuneConfig::default();
    let (mut diff, mut list) = (false, false);
    let mut dump: Option<String> = None;
    let mut single: Option<String> = None;
    let mut log2: Option<(String, String, usize)> = None; // (path, which, MB)
    let mut refprog: Option<String> = None;
    let mut refobj: Option<String> = None;
    let (mut records, mut show_hints, mut all_cands, mut run_hints) = (false, false, false, false);
    let mut write_hints: Option<String> = None;
    let mut hints_blob: Option<String> = None;
    let mut set_hints: Option<String> = None;
    let mut want_timing = false;
    let mut a = std::env::args().skip(1);
    while let Some(x) = a.next() {
        match x.as_str() {
            "-p" => cfg.prog = a.next(),
            "-t" => cfg.prog_type = a.next(),
            "-b" => cfg.budget = a.next().and_then(|s| s.parse().ok()).unwrap_or_else(|| usage()),
            "-s" => cfg.max_secs = a.next().and_then(|s| s.parse().ok()).unwrap_or_else(|| usage()),
            "--gain" => cfg.min_gain_pct = a.next().and_then(|s| s.parse().ok()).unwrap_or_else(|| usage()),
            "--places" => {
                cfg.places = a
                    .next()
                    .unwrap_or_else(|| usage())
                    .split(',')
                    .map(|p| match p {
                        "edge" | "e" => Place::Edge,
                        "merge" | "m" => Place::Merge,
                        _ => usage(),
                    })
                    .collect()
            }
            "--no-loops" => cfg.loops = false,
            "--no-min" => cfg.minimize = false,
            "--flips" => cfg.flip_budget = a.next().and_then(|s| s.parse().ok()).unwrap_or_else(|| usage()),
            "--no-forget" => cfg.no_forget = true,
            "-P" => cfg.base_popt = a.next().unwrap_or_else(|| usage()),
            "-g" => cfg.gopt = a.next().unwrap_or_else(|| usage()),
            "--dump" => dump = a.next(),
            "--diff" => diff = true,
            "--list" => list = true,
            "--popt" => single = a.next(),
            "--ref" => refprog = a.next(),
            "--ref-obj" => refobj = a.next(),
            "--log2" => {
                // --log2 PATH WHICH(orig|base) MB: write the tail of a level-2 verifier log and exit
                let path = a.next().unwrap_or_else(|| usage());
                let which = a.next().unwrap_or_else(|| usage());
                let mb = a.next().and_then(|s| s.parse().ok()).unwrap_or_else(|| usage());
                log2 = Some((path, which, mb));
            }
            "--records" => records = true,
            "--all-candidates" => all_cands = true,
            "--write-hints" => write_hints = Some(a.next().unwrap_or_else(|| usage())),
            "--hints-blob" => hints_blob = Some(a.next().unwrap_or_else(|| usage())),
            "--show-hints" => show_hints = true,
            "--run-hints" => run_hints = true,
            "--set-hints" => set_hints = Some(a.next().unwrap_or_else(|| usage())),
            "--timing" => want_timing = true,
            "-v" => cfg.verbose = true,
            s if s.starts_with('-') => usage(),
            s => cfg.obj = s.to_string(),
        }
    }
    if cfg.obj.is_empty() {
        usage();
    }
    let name = std::path::Path::new(&cfg.obj).file_name().map_or(String::new(), |s| s.to_string_lossy().into_owned());
    if show_hints {
        match hints::read_object(&cfg.obj) {
            Ok(r) => {
                println!("# {} in {name}: {} records (prog func off kind loc umin umax smin smax insn)", hints::SECTION, r.len());
                for x in &r {
                    println!("HINT\t{}", hints::to_line(x));
                }
                return;
            }
            Err(e) => {
                eprintln!("epass-tune: {e}");
                std::process::exit(1);
            }
        }
    }
    if let Some(f) = &set_hints {
        if write_hints.is_none() && hints_blob.is_none() {
            usage();
        }
        let text = std::fs::read_to_string(f).unwrap_or_else(|e| {
            eprintln!("epass-tune: {f}: {e}");
            std::process::exit(2)
        });
        let recs = hints::parse_text(&text.lines().map(|l| l.strip_prefix("HINT\t").unwrap_or(l)).collect::<Vec<_>>().join("\n")).unwrap_or_else(|e| {
            eprintln!("epass-tune: {f}: {e}");
            std::process::exit(2)
        });
        if let Some(out) = &write_hints {
            if let Err(e) = hints::write_object(&cfg.obj, out, &recs) {
                eprintln!("epass-tune: {e}");
                std::process::exit(2);
            }
            println!("WROTE\t{out}\trecords={}", recs.len());
        }
        if let Some(b) = &hints_blob {
            if let Err(e) = std::fs::write(b, hints::encode(&recs)) {
                eprintln!("epass-tune: {b}: {e}");
                std::process::exit(2);
            }
        }
        return;
    }
    if records {
        run_records(&cfg, &name, write_hints.as_deref(), hints_blob.as_deref(), all_cands, want_timing);
        return;
    }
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
    if run_hints {
        run_section(&dcfg, &name, diff);
        return;
    }
    if let Some((path, which, mb)) = log2 {
        let mut o = open(&dcfg).unwrap_or_else(|e| {
            eprintln!("epass-tune: {e}");
            std::process::exit(2)
        });
        let mut insns = o.insns.clone();
        if which == "base" {
            insns = epass_repair::drive::compile(&o.insns, &o.facts, &cfg.gopt, &cfg.base_popt).unwrap_or_else(|e| {
                eprintln!("epass-tune: {e}");
                std::process::exit(2)
            }).insns;
        } else if let Some(p) = which.strip_prefix("popt:") {
            let popt = if cfg.base_popt.is_empty() { p.to_string() } else { format!("{},{p}", cfg.base_popt) };
            insns = epass_repair::drive::compile(&o.insns, &o.facts, &cfg.gopt, &popt).unwrap_or_else(|e| {
                eprintln!("epass-tune: {e}");
                std::process::exit(2)
            }).insns;
        }
        let mut lr = o.load_sized(&insns, 2, mb << 20);
        if lr.fd.is_none() && lr.log.is_empty() {
            o.use_btf = true;
            lr = o.load_sized(&insns, 2, mb << 20);
        }
        let _ = std::fs::write(&path, &lr.log);
        println!("LOG2\t{}\tbytes={}\tfd={}\terrno={}", path, lr.log.len(), u8::from(lr.fd.is_some()), lr.errno);
        return;
    }
    if list {
        let o = match open(&dcfg) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("epass-tune: {e}");
                std::process::exit(2);
            }
        };
        match list_candidates(&o.insns, &o.facts, &cfg.gopt, &cfg.base_popt) {
            Ok(c) => {
                println!("INFO\t{}\t{}\tinsns={}\tcands={}", name, o.sec, o.insns.len(), c.len());
                for (k, c) in c.iter().enumerate() {
                    println!("CAND\t{k}\tfunc={}\tat={}\tr{}\tloop={}\tinputs={}\tconst={}\tfits32={}\tscalar={}", c.func, c.at, c.reg, u8::from(c.loop_header), c.inputs, c.const_inputs, u8::from(c.fits32), u8::from(c.scalar));
                }
            }
            Err(e) => {
                eprintln!("epass-tune: candidates: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(p) = single {
        // One compile+load of an explicit popt (no search).
        let o = match open(&dcfg) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("epass-tune: {e}");
                std::process::exit(2);
            }
        };
        let popt = if cfg.base_popt.is_empty() { p.clone() } else { format!("{},{p}", cfg.base_popt) };
        match epass_repair::drive::compile(&o.insns, &o.facts, &cfg.gopt, &popt) {
            Err(e) => {
                println!("ONE\t{name}\tcompile-error\t{}", e.lines().next().unwrap_or(""));
                std::process::exit(1);
            }
            Ok(c) => {
                let lr = o.load_sized(&c.insns, 0, 1 << 20);
                let pr = epass_repair::vlog::parse(&lr.log);
                println!(
                    "ONE\t{name}\t{}\tinsns={}\tprocessed={}\tpeak_states={}\ttotal_states={}\tvtime_us={}\ttagged={}\t{}",
                    if lr.fd.is_some() { "OK" } else { "REJECTED" },
                    c.insns.len(),
                    opt(pr.stats.processed),
                    opt(pr.stats.peak_states),
                    opt(pr.stats.total_states),
                    opt(pr.stats.verification_time_us),
                    c.origins.iter().filter(|&&x| epass_core::passes::forget::is_forget_origin(x)).count(),
                    pr.msgs.join(" | ").replace('\t', " ")
                );
                if let Some(d) = &dump {
                    let _ = std::fs::write(format!("{d}.one.bin"), bytes(&c.insns));
                }
                std::process::exit(i32::from(lr.fd.is_none()));
            }
        }
    }
    let rep = match tune(&cfg) {
        Ok(r) => r,
        Err(e) => {
            println!("SUMMARY\t{name}\tERROR\t{}", e.replace('\t', " "));
            std::process::exit(2);
        }
    };
    println!("{}", Trial::tsv_header().replacen("n\t", "TRIAL\tn\t", 1));
    for t in &rep.trials {
        println!("TRIAL\t{}", t.tsv());
    }
    let b = rep.baseline.clone().unwrap_or_default();
    let best_cost = rep.best_cost();
    let ratio = match (b.processed, rep.best.trial.processed) {
        (Some(base), Some(best)) if b.accepted && rep.best.place.is_some() && best > 0 => format!("{:.3}", base as f64 / best as f64),
        _ => "-".into(),
    };
    println!(
        "SUMMARY\t{}\t{}\torig_insns={}\torig_ok={}\torig_processed={}\tbase_ok={}\tbase_processed={}\tbase_peak={}\tbase_vtime_us={}\tbase_insns={}\tcands={}\tcands_loop={}\tbest_ok={}\tbest_processed={}\tbest_peak={}\tbest_vtime_us={}\tbest_insns={}\tbest_tagged={}\tbest_sites={}\tbest_flips={}\tflip_cands={}\tprobed={}\tstack_full={}\tbest_place={}\tratio={}\tloads={}\tsearch_wall_ms={}\tcompile_ms={}\tload_ms={}\tstopped={}\tbaseline_error={}\tbase_msg={}",
        name,
        rep.sec,
        rep.orig_insns,
        u8::from(rep.orig.accepted),
        opt(rep.orig.processed),
        u8::from(b.accepted),
        opt(b.processed),
        opt(b.peak_states),
        opt(b.vtime_us),
        rep.baseline_insns.len(),
        rep.cands.len(),
        rep.cands.iter().filter(|c| c.loop_header).count(),
        u8::from(rep.best.place.is_some() && rep.best.trial.accepted),
        opt(best_cost),
        opt(if rep.best.place.is_some() { rep.best.trial.peak_states } else { b.peak_states }),
        opt(if rep.best.place.is_some() { rep.best.trial.vtime_us } else { b.vtime_us }),
        if rep.best.place.is_some() { rep.best.insns.len() } else { rep.baseline_insns.len() },
        if rep.best.place.is_some() { rep.best.trial.tagged } else { 0 },
        rep.best.set.len(),
        rep.best.flips.len(),
        rep.flip_cands.len(),
        rep.probed,
        u8::from(rep.stack_full),
        rep.best.place.map_or("-", |p| p.name()),
        ratio,
        rep.loads,
        rep.wall_us / 1000,
        rep.compile_us / 1000,
        rep.load_us / 1000,
        rep.stopped,
        rep.baseline_error.clone().unwrap_or_default().replace('\t', " "),
        b.msg.replace('\t', " ")
    );
    if want_timing {
        let run = Run {
            obj: &name,
            prog: cfg.prog.as_deref().unwrap_or("-"),
            status: if rep.orig.accepted { "LOADED" } else { "REJECTED" },
            rounds: None,
            compile_us: timing::take_compile_us(),
            total_us: rep.wall_us.saturating_sub(rep.open_us),
            orig_insns: rep.orig_insns,
            out_insns: Some(if rep.best.place.is_some() { rep.best.insns.len() } else { rep.baseline_insns.len() }),
        };
        println!("{}", timing::line(&run, &timing::take_load_log()));
    }
    for &k in &rep.best.set {
        let c = &rep.cands[k];
        println!("KEPT\t{k}\tfunc={}\tat={}\tr{}\tloop={}\tfits32={}\tinputs={}\tconst={}", c.func, c.at, c.reg, u8::from(c.loop_header), u8::from(c.fits32), c.inputs, c.const_inputs);
    }
    if !rep.best.popt.is_empty() {
        println!("BESTPOPT\t{}\tgopt={}", rep.best.popt, cfg.gopt);
    }
    for a in &rep.best.flips {
        println!("KEPTFLIP\t{a}");
    }
    if let Some(d) = &dump {
        let _ = std::fs::write(format!("{d}.orig.bin"), bytes(&open(&dcfg).map(|o| o.insns.clone()).unwrap_or_default()));
        if rep.baseline.is_some() {
            let _ = std::fs::write(format!("{d}.base.bin"), bytes(&rep.baseline_insns));
        }
        if rep.best.place.is_some() {
            let _ = std::fs::write(format!("{d}.best.bin"), bytes(&rep.best.insns));
        }
    }
    if diff {
        run_diff(&dcfg, &rep, refprog.as_deref(), refobj.as_deref());
    }
}

fn run_diff(dcfg: &Config, rep: &epass_repair::tune::TuneReport, refprog: Option<&str>, refobj: Option<&str>) {
    let o = match open(dcfg) {
        Ok(o) => o,
        Err(_) => return,
    };
    let ty = o.ptype;
    if !difftest::supported(ty) {
        println!("DIFF\tskipped\ttype={ty}\tnot run: program type has no side-effect-free test run");
        return;
    }
    drop(o);
    let ins = difftest::inputs();
    // `--ref NAME`: a program of the same object with the same intended behaviour replaces the
    // original as the reference when the original itself does not load (complexity rejection).
    let rcfg = Config { prog: refprog.map(str::to_string).or_else(|| dcfg.prog.clone()), obj: refobj.map_or_else(|| dcfg.obj.clone(), str::to_string), ..dcfg.clone() };
    let orig = difftest::behave(&rcfg, None, &ins);
    let orig2 = difftest::behave(&rcfg, None, &ins);
    let base = if rep.baseline.is_some() { Some(difftest::behave(dcfg, Some(&rep.baseline_insns), &ins)) } else { None };
    let best = if rep.best.place.is_some() { Some(difftest::behave(dcfg, Some(&rep.best.insns), &ins)) } else { None };
    let (Ok(orig), Ok(orig2)) = (orig, orig2) else {
        println!("DIFF\terror\tcould not run the original");
        return;
    };
    if orig.slow {
        println!("DIFF\tskipped\ttype={ty}\tnot run: one test run takes more than 20 ms (spinning or heavy program)");
        return;
    }
    let stable = orig == orig2;
    let ok_runs = orig.runs.iter().filter(|r| r.0 >= 0 || r.0 == i64::from(u32::MAX)).count();
    let cmp = |x: &Option<Result<difftest::Behaviour, String>>| -> String {
        match x {
            Some(Ok(b)) if !b.loaded => "not-loaded".into(),
            Some(Ok(b)) => {
                let same = b.runs.iter().zip(&orig.runs).filter(|(a, c)| a == c).count();
                let mism_ret = b.runs.iter().zip(&orig.runs).filter(|(a, c)| a.0 != c.0).count();
                let mism_pkt = b.runs.iter().zip(&orig.runs).filter(|(a, c)| a.0 == c.0 && a.1 != c.1).count();
                format!("same={same}/{} ret_mismatch={mism_ret} pkt_mismatch={mism_pkt} maps_same={}", b.runs.len(), u8::from(b.maps == orig.maps))
            }
            Some(Err(e)) => format!("error:{e}"),
            None => "n/a".into(),
        }
    };
    println!(
        "DIFF\tran\ttype={ty}\tinputs={}\torig_deterministic={}\torig_ok_runs={ok_runs}\tbase: {}\tbest: {}",
        ins.len(),
        u8::from(stable),
        cmp(&base),
        cmp(&best)
    );
    // Timing (shared guest, noisy): sum over inputs of the best of 3 batches of 300 runs, ns per packet.
    let t = |i: Option<&[epass_core::bpf::BpfInsn]>| difftest::time_total_ns(dcfg, i, &ins, 300, 3).ok().flatten();
    let (t0, t1) = (t(None), t(if rep.baseline.is_some() { Some(&rep.baseline_insns) } else { None }));
    let t2 = if rep.best.place.is_some() { t(Some(&rep.best.insns)) } else { None };
    let f = |v: Option<f64>| v.map_or("-".to_string(), |x| format!("{x:.0}"));
    println!("TIME\torig_ns_total={}\tbase_ns_total={}\tbest_ns_total={}", f(t0), f(t1), f(t2));
}

fn run_records(cfg: &TuneConfig, name: &str, write: Option<&str>, blob: Option<&str>, all: bool, want_timing: bool) {
    let res = if all { all_records(cfg).map_err(RecError::Other) } else { tune_records(cfg) };
    let rep = match res {
        Ok(r) => r,
        Err(RecError::NoChannel(e)) => {
            eprintln!("epass-tune: {e}");
            println!("SUMMARY\t{name}\tERROR\tno hint channel: {}", e.replace('\t', " "));
            std::process::exit(3);
        }
        Err(RecError::NotVerified(e)) => {
            eprintln!("epass-tune: {e}");
            println!("SUMMARY\t{name}\tERROR\tnot verified: {}", e.replace('\t', " "));
            std::process::exit(4);
        }
        Err(RecError::Other(e)) => {
            println!("SUMMARY\t{name}\tERROR\t{}", e.replace('\t', " "));
            std::process::exit(2);
        }
    };
    println!("{}", Trial::tsv_header().replacen("n\t", "TRIAL\tn\t", 1));
    for t in &rep.trials {
        println!("TRIAL\t{}", t.tsv());
    }
    let best_ok = rep.best.as_ref().is_some_and(|t| t.accepted) || rep.orig.accepted;
    let best = rep.best_cost().or(if rep.orig.accepted { rep.orig.processed } else { None });
    println!(
        "SUMMARY\t{}\t{}\tmode=records\tprog={}\torig_insns={}\torig_ok={}\torig_processed={}\tbest_ok={}\tbest_processed={}\tbest_records={}\tbest_sites={}\tcands={}\tcands_loop={}\tprobed={}\tloads={}\tsearch_wall_ms={}\tload_ms={}\tstopped={}\tunnamed={}\tfuncs={}\tcand_error={}\torig_msg={}",
        name,
        rep.sec,
        rep.prog,
        rep.orig_insns,
        u8::from(rep.orig.accepted),
        opt(rep.orig.processed),
        u8::from(best_ok),
        opt(best),
        rep.records.len(),
        rep.set.len(),
        rep.cands.len(),
        rep.cands.iter().filter(|c| c.loop_header).count(),
        rep.probed,
        rep.loads,
        rep.wall_us / 1000,
        rep.load_us / 1000,
        rep.stopped,
        rep.unnamed.len(),
        rep.layout.funcs().len(),
        rep.cand_error.clone().unwrap_or_default().replace('\t', " "),
        rep.orig.msg.replace('\t', " ")
    );
    if want_timing {
        let run = Run {
            obj: name,
            prog: &rep.prog,
            status: if rep.orig.accepted { "LOADED" } else { "REJECTED" },
            rounds: None,
            compile_us: timing::take_compile_us(),
            total_us: rep.wall_us.saturating_sub(rep.open_us),
            orig_insns: rep.orig_insns,
            out_insns: Some(rep.orig_insns),
        };
        println!("{}", timing::line(&run, &timing::take_load_log()));
    }
    for &(k, v) in &rep.set {
        let c = &rep.cands[k];
        println!("KEPT\t{k}\tfunc={}\tat={}\tr{}\tvariant={}\tloop={}\tfits32={}\tscalar={}", c.func, c.at, c.reg, v.name(), u8::from(c.loop_header), u8::from(c.fits32), u8::from(c.scalar));
    }
    for (r, k) in rep.named.iter().zip(rep.records.iter().filter(|k| !rep.unnamed.contains(k))) {
        let i = rep.insns.get(k.abs as usize).copied().unwrap_or_default();
        println!("HINT\t{}\tabs={}\tinsn={:02x}/{}/{}/{}/{}", hints::to_line(r), k.abs, i.code, i.dst, i.src, i.off, i.imm);
    }
    if !rep.unnamed.is_empty() {
        eprintln!("epass-tune: {} records lie outside every named function (the object has no BTF func_info): not stored", rep.unnamed.len());
    }
    if let Some(out) = write {
        let existing = match hints::read_object(&cfg.obj) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("epass-tune: {}: {e}", cfg.obj);
                std::process::exit(2);
            }
        };
        let recs = hints::merge(&existing, &rep.prog, &rep.named);
        if let Err(e) = hints::write_object(&cfg.obj, out, &recs) {
            eprintln!("epass-tune: {e}");
            std::process::exit(2);
        }
        println!("WROTE\t{out}\trecords={}\tprog_records={}", recs.len(), rep.named.len());
    }
    if let Some(b) = blob {
        let existing = hints::read_object(&cfg.obj).unwrap_or_default();
        let recs = hints::merge(&existing, &rep.prog, &rep.named);
        if let Err(e) = std::fs::write(b, hints::encode(&recs)) {
            eprintln!("epass-tune: {b}: {e}");
            std::process::exit(2);
        }
    }
}

/// `--run-hints`: load the program once without and once with the records its object's section holds for it
/// (placed and checked as libbpf does, sent by this driver's own loader), and with `--diff` test-run both.
fn run_section(dcfg: &Config, name: &str, diff: bool) {
    let recs = hints::read_object(&dcfg.obj).unwrap_or_else(|e| {
        eprintln!("epass-tune: {e}");
        std::process::exit(2)
    });
    let mut o = open(dcfg).unwrap_or_else(|e| {
        eprintln!("epass-tune: {e}");
        std::process::exit(2)
    });
    let prog = o.name.to_string_lossy().into_owned();
    let layout = hints::Layout::new(o.funcs.clone(), o.insns.len() as u32);
    let (placed, dropped) = place_records(&prog, &layout, &o.insns, &recs);
    let mut a = o.load_hinted(&o.insns, 0, 1 << 20, &[]);
    if a.fd.is_none() && o.func_type_id > 0 && a.log.contains("prog BTF") {
        o.use_btf = true;
        a = o.load_hinted(&o.insns, 0, 1 << 20, &[]);
    }
    let b = o.load_hinted(&o.insns, 0, 1 << 20, &placed);
    let (pa, pb) = (epass_repair::vlog::parse(&a.log), epass_repair::vlog::parse(&b.log));
    let counts = epass_repair::rtune::hint_counts(&b.log).map_or("-".to_string(), |(n, ap, ig)| format!("{n}/{ap}/{ig}"));
    println!(
        "RUNHINTS\t{name}\tprog={prog}\trecords={}\tplaced={}\tdropped={dropped}\torig_ok={}\torig_processed={}\thinted_ok={}\thinted_processed={}\trecords_applied_ignored={counts}",
        recs.iter().filter(|r| r.prog == prog).count(),
        placed.len(),
        u8::from(a.fd.is_some()),
        opt(pa.stats.processed),
        u8::from(b.fd.is_some()),
        opt(pb.stats.processed)
    );
    if !diff {
        return;
    }
    let ty = o.ptype;
    drop(o);
    if !difftest::supported(ty) {
        println!("DIFF\tskipped\ttype={ty}\tnot run: program type has no side-effect-free test run");
        return;
    }
    let ins = difftest::inputs();
    let r0 = difftest::behave_hinted(dcfg, None, &[], &ins);
    let r1 = difftest::behave_hinted(dcfg, None, &[], &ins);
    let r2 = difftest::behave_hinted(dcfg, None, &placed, &ins);
    match (r0, r1, r2) {
        (Ok(x), Ok(y), Ok(z)) if x.loaded && z.loaded => {
            if x.slow {
                println!("DIFF\tskipped\ttype={ty}\tnot run: one test run takes more than 20 ms");
                return;
            }
            let same = z.runs.iter().zip(&x.runs).filter(|(p, q)| p == q).count();
            println!(
                "DIFF\tran\ttype={ty}\tinputs={}\torig_deterministic={}\twith_records: same={same}/{} maps_same={}",
                ins.len(),
                u8::from(x == y),
                z.runs.len(),
                u8::from(z.maps == x.maps)
            );
        }
        (Ok(x), _, Ok(z)) => println!("DIFF\tnot-loaded\ttype={ty}\torig_loaded={}\twith_records_loaded={}", u8::from(x.loaded), u8::from(z.loaded)),
        _ => println!("DIFF\terror\ttype={ty}"),
    }
}
