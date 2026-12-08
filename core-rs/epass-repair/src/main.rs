//! `epass-load`: load a BPF object's program, repairing verifier rejections
//! from the verifier log only (no kernel changes).
//!
//! ```text
//! epass-load [-p PROG] [-r ROUNDS] [-g GOPT] [-P POPT] [-o OUT.bin] [-t TYPE] [-v] [--tsv] [--timing] obj.o
//! ```
//! Exit status: 0 loaded (possibly repaired), 1 not loaded, 2 usage/other error.

use epass_repair::drive::{repair, Config};
use epass_repair::timing::{self, Run};

fn base_name(path: &str) -> String {
    std::path::Path::new(path).file_name().map_or(String::new(), |s| s.to_string_lossy().into_owned())
}

fn usage() -> ! {
    eprintln!("usage: epass-load [-p PROG] [-r ROUNDS] [-g GOPT] [-P BASE_POPT] [-o OUT.bin] [-t TYPE] [-v] [--tsv] [--run HEX,..] [--apply POPT [--poison] [--tighten K] | --raw] [--level 1|2] [--full-log F] [--ranges FILE] [--timing] obj.o");
    std::process::exit(2);
}

fn main() {
    let mut cfg = Config { obj: String::new(), prog: None, max_rounds: 12, gopt: String::new(), base_popt: String::new(), verbose: false, out: None, prog_type: None, run_inputs: Vec::new(), run_ctx: Vec::new(), map_init: Vec::new(), apply: None, level: 1, tighten: 0, ranges: None };
    let mut raw = false;
    let mut poison = false;
    let mut full_log: Option<String> = None;
    let mut tsv = false;
    let mut want_timing = false;
    let mut log_path: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-p" => cfg.prog = args.next(),
            "-r" => cfg.max_rounds = args.next().and_then(|s| s.parse().ok()).unwrap_or_else(|| usage()),
            "-g" => cfg.gopt = args.next().unwrap_or_else(|| usage()),
            "-P" => cfg.base_popt = args.next().unwrap_or_else(|| usage()),
            "-o" => cfg.out = args.next(),
            "-t" => cfg.prog_type = args.next(),
            "-v" => cfg.verbose = true,
            "--apply" => cfg.apply = Some(args.next().unwrap_or_else(|| usage())),
            "--raw" => raw = true,
            "--poison" => poison = true,
            "--level" => cfg.level = args.next().and_then(|s| s.parse().ok()).unwrap_or_else(|| usage()),
            "--tighten" => cfg.tighten = args.next().and_then(|s| s.parse().ok()).unwrap_or_else(|| usage()),
            "--ranges" => cfg.ranges = args.next(),
            "--full-log" => full_log = args.next(),
            "--tsv" => tsv = true,
            "--timing" => want_timing = true,
            "--log" => log_path = args.next(),
            "--run" => {
                // comma-separated hex packets: an entry may be DATAHEX/CTXHEX (ctx_in for BPF_PROG_TEST_RUN)
                let hexb = |h: &str| -> Vec<u8> { (0..h.len() / 2).filter_map(|i| u8::from_str_radix(h.get(2 * i..2 * i + 2).unwrap_or("zz"), 16).ok()).collect() };
                for h in args.next().unwrap_or_else(|| usage()).split(',') {
                    let (d, c) = h.split_once('/').unwrap_or((h, ""));
                    cfg.run_inputs.push(hexb(d));
                    cfg.run_ctx.push(hexb(c));
                }
            }
            "--map-init" => {
                // MAPNAME:KEYHEX:VALHEX (repeatable)
                let a = args.next().unwrap_or_else(|| usage());
                let p: Vec<&str> = a.splitn(3, ':').collect();
                if p.len() != 3 {
                    usage();
                }
                let hexb = |h: &str| -> Vec<u8> { (0..h.len() / 2).filter_map(|i| u8::from_str_radix(h.get(2 * i..2 * i + 2).unwrap_or("zz"), 16).ok()).collect() };
                cfg.map_init.push((p[0].to_string(), hexb(p[1]), hexb(p[2])));
            }
            s if s.starts_with('-') => usage(),
            s => cfg.obj = s.to_string(),
        }
    }
    if cfg.obj.is_empty() {
        usage();
    }
    if poison {
        // poisoned trap blocks (gopt `poison`)
        cfg.gopt = if cfg.gopt.is_empty() { "poison".to_string() } else { format!("{},poison", cfg.gopt) };
    }
    if raw || cfg.apply.is_some() {
        let a = match epass_repair::drive::apply(&cfg, raw) {
            Ok(a) => a,
            Err(e) => {
                println!("APPLY_ERROR\t{e}");
                std::process::exit(2);
            }
        };
        if let Some(p) = &full_log {
            let _ = std::fs::write(p, &a.log);
        }
        println!(
            "APPLY\tptype={}\tloaded={}\terrno={}\torig_insns={}\tout_insns={}\tidentical={}\tfp_exact={:016x}\tfp_struct={:016x}\tprocessed={}\tpoison={}\tgopt={}\tpopt={}",
            a.ptype, u8::from(a.loaded), a.errno, a.orig_insns, a.out_insns, u8::from(a.identical_to_original), a.fp_exact, a.fp_struct,
            a.processed.map_or("-".into(), |v| v.to_string()), u8::from(poison), cfg.gopt, a.popt
        );
        if want_timing {
            let run = Run {
                obj: &base_name(&cfg.obj),
                prog: cfg.prog.as_deref().unwrap_or("-"),
                status: if a.loaded { "LOADED" } else { "REJECTED" },
                rounds: None,
                compile_us: timing::take_compile_us(),
                total_us: a.total_us,
                orig_insns: a.orig_insns,
                out_insns: Some(a.out_insns),
            };
            println!("{}", timing::line(&run, &timing::take_load_log()));
        }
        if !a.loaded {
            println!("FAIL\tinsn={}\torigin={}\ttext={}\tmsg={}", a.fail_insn.map_or("-".into(), |v| v.to_string()), a.origin_insn.map_or("-".into(), |v| v.to_string()), a.fail_text.clone().unwrap_or_default(), a.msg);
        }
        for (i, (hex, rv)) in a.runs.iter().enumerate() {
            let (n, h, c) = a.run_out.get(i).copied().unwrap_or((0, 0, 0));
            println!("RUN\t{hex}\t{rv}\t{n}\t{h:016x}\t{c:016x}");
        }
        std::process::exit(if a.loaded { 0 } else { 1 });
    }
    let rep = match repair(&cfg) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("epass-load: {e}");
            std::process::exit(2);
        }
    };
    if let Some(p) = &log_path {
        let _ = std::fs::write(p, &rep.last_log);
    }
    println!("INFO\tptype={}", rep.ptype);
    if let Some(e) = &rep.baseline_error {
        eprintln!("epass-load: the default pipeline did not compile the program: {e}");
    }
    let name = base_name(&cfg.obj);
    if want_timing {
        let run = Run {
            obj: &name,
            prog: cfg.prog.as_deref().unwrap_or("-"),
            status: if rep.loaded { "LOADED" } else { "REJECTED" },
            rounds: Some(rep.rounds.len()),
            compile_us: timing::take_compile_us(),
            total_us: rep.total_us,
            orig_insns: rep.orig_insns,
            out_insns: rep.loaded.then_some(rep.final_insns.len()),
        };
        println!("{}", timing::line(&run, &timing::take_load_log()));
    }
    if tsv {
        // one line: obj loaded rounds orig_insns final_insns verifier_us compile_us narrowed popt gave_up
        // obj status repair_rounds orig_insns baseline_insns final_insns first_verifier_us final_verifier_us compile_us narrowed popt gave_up
        println!(
            "TSV\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            name,
            if rep.loaded { "LOADED" } else { "REJECTED" },
            rep.rounds.len().saturating_sub(1),
            rep.orig_insns,
            rep.baseline_insns.map_or("-".to_string(), |v| v.to_string()),
            if rep.loaded { rep.final_insns.len().to_string() } else { "-".to_string() },
            rep.rounds.first().and_then(|r| r.verifier_us).map_or("-".to_string(), |v| v.to_string()),
            if rep.loaded { rep.rounds.last().and_then(|r| r.verifier_us).map_or("-".to_string(), |v| v.to_string()) } else { "-".to_string() },
            rep.total_compile_us,
            rep.narrowed,
            rep.popt.replace('\t', " "),
            rep.gave_up.clone().unwrap_or_default().replace('\t', " ")
        );
    }
    for r in &rep.rounds {
        println!(
            "round {:>2}: {:<9} insns={:<5} verifier_us={:<8} compile_us={:<6} {}{}",
            r.n,
            if r.loaded { "LOADED" } else { "rejected" },
            r.insns,
            r.verifier_us.map_or("-".into(), |v| v.to_string()),
            r.compile_us,
            r.action,
            if r.narrowing { " [narrowing]" } else { "" }
        );
        if !r.loaded {
            println!(
                "          errno={} insn {} (original {}) `{}` -- {:?}: {}",
                r.errno,
                r.fail_insn.map_or("-".into(), |v| v.to_string()),
                r.origin_insn.map_or("-".into(), |v| v.to_string()),
                r.fail_text.clone().unwrap_or_default(),
                r.class,
                r.msg
            );
        }
    }
    for (i, (hex, rv)) in rep.runs.iter().enumerate() {
        let (n, h, c) = rep.run_out.get(i).copied().unwrap_or((0, 0, 0));
        println!("RUN\t{hex}\t{rv}\t{n}\t{h:016x}\t{c:016x}");
    }
    if rep.loaded {
        println!(
            "LOADED after {} repair round(s): {} -> {} insns; verifier time {} us (all rounds); ePass compile {} us; popt='{}'{}",
            rep.rounds.len() - 1,
            rep.orig_insns,
            rep.final_insns.len(),
            rep.total_verifier_us,
            rep.total_compile_us,
            rep.popt,
            if rep.narrowed { "; NARROWING repair applied" } else { "" }
        );
        std::process::exit(0);
    }
    println!("NOT LOADED: {}", rep.gave_up.unwrap_or_default());
    std::process::exit(1);
}
