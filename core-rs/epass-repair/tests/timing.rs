//! The `--timing` line of the drivers and the records behind it. None of this needs a kernel.

use epass_repair::timing::{self, LoadRec, Run};

const TRAILER: &str = "verification time 35 usec\nstack depth 104\nprocessed 64 insns (limit 1000000) max_states_per_insn 0 total_states 4 peak_states 4 mark_read 2\n";

#[test]
fn stats_come_from_the_end_of_a_long_log() {
    let log = format!("{}{}", "0: (b7) r0 = 0\n".repeat(10_000), TRAILER);
    let st = timing::tail_stats(&log);
    assert_eq!(st.verification_time_us, Some(35));
    assert_eq!(st.processed, Some(64));
    assert_eq!(st.stack_depth, Some(104));
}

#[test]
fn a_log_without_statistics_has_none() {
    let st = timing::tail_stats("R1 invalid mem access 'scalar'\n");
    assert_eq!(st.verification_time_us, None);
    assert_eq!(st.processed, None);
    assert_eq!(timing::tail_stats("").processed, None);
}

#[test]
fn the_cut_never_splits_a_character() {
    // 4,096 bytes back from the end falls inside a multi-byte character
    let log = format!("{}{}", "\u{e9}".repeat(3000), TRAILER);
    assert_eq!(timing::tail_stats(&log).processed, Some(64));
}

#[test]
fn records_are_taken_once() {
    let _ = timing::take_load_log();
    timing::note_load(1, 0, 812, TRAILER);
    timing::note_load(2, 13, 40, "R1 invalid mem access\n");
    let recs = timing::take_load_log();
    assert_eq!(
        recs,
        vec![
            LoadRec { wall_us: 812, level: 1, errno: 0, verifier_us: Some(35), processed: Some(64) },
            LoadRec { wall_us: 40, level: 2, errno: 13, verifier_us: None, processed: None },
        ]
    );
    assert!(timing::take_load_log().is_empty());
}

fn run<'a>() -> Run<'a> {
    Run { obj: "x.bpf.o", prog: "p", status: "LOADED", rounds: Some(2), compile_us: 137, total_us: 5000, orig_insns: 60, out_insns: Some(59) }
}

#[test]
fn the_line_sums_every_load() {
    let recs = vec![
        LoadRec { wall_us: 900, level: 1, errno: 13, verifier_us: Some(30), processed: Some(50) },
        LoadRec { wall_us: 100, level: 2, errno: 13, verifier_us: Some(31), processed: Some(50) },
        LoadRec { wall_us: 700, level: 1, errno: 0, verifier_us: Some(35), processed: Some(64) },
    ];
    let l = timing::line(&run(), &recs);
    let f: Vec<&str> = l.split('\t').collect();
    assert_eq!(f[0], "TIMING");
    let get = |k: &str| f.iter().find_map(|x| x.strip_prefix(&format!("{k}="))).unwrap_or_else(|| panic!("no {k} in {l}")).to_string();
    assert_eq!(get("obj"), "x.bpf.o");
    assert_eq!(get("prog"), "p");
    assert_eq!(get("status"), "LOADED");
    assert_eq!(get("rounds"), "2");
    assert_eq!(get("loads"), "3");
    assert_eq!(get("compile_us"), "137");
    assert_eq!(get("load_us"), "1700");
    assert_eq!(get("verifier_us"), "96");
    assert_eq!(get("total_us"), "5000");
    assert_eq!(get("processed"), "64"); // the accepted load, not the last record of a failed one
    assert_eq!(get("orig_insns"), "60");
    assert_eq!(get("out_insns"), "59");
    assert_eq!(get("attempts"), "900:1:13:30:50,100:2:13:31:50,700:1:0:35:64");
    assert_eq!(f.len(), 14);
    assert!(!l.contains('\n'));
}

#[test]
fn a_run_without_loads_says_so() {
    let mut r = run();
    r.rounds = None;
    r.out_insns = None;
    let l = timing::line(&r, &[]);
    assert!(l.contains("\trounds=-\t"));
    assert!(l.contains("\tloads=0\t"));
    assert!(l.contains("\tverifier_us=-\t"));
    assert!(l.contains("\tprocessed=-\t"));
    assert!(l.ends_with("\tattempts=-"));
}

#[test]
fn compile_time_is_summed_and_taken() {
    let _ = timing::take_compile_us();
    timing::note_compile(120);
    timing::note_compile(30);
    assert_eq!(timing::take_compile_us(), 150);
    assert_eq!(timing::take_compile_us(), 0);
}
