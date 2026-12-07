#!/usr/bin/env python3
"""results/tuner_618.md from $EVAL_COST_WORK/across/tune_raw/*, the behaviour runs and the replay of test_cls_redirect on 6.12 (raw/replay_cls_redirect_on_612_fixed.txt)"""
import glob, os, re, sys, statistics, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
from parse_raw import parse
from lib import *
T = f"{W}/across/tune_raw"
def n(d, k):
    v = d.get(k, "-")
    return int(v) if re.fullmatch(r"\d+", v or "") else None
def fm(x): return "-" if x is None else f"{x:,}"
# The tracexec programs (section A) are made by mk_tuner_table_tracexec.py from the loader and search outputs of the repository tree; the rest of this file is the earlier measurement.
md = ["# The search driver on Linux 6.18.66\n"]
tx = os.path.join(L, "results", "tuner_618_tracexec.md")
if not os.path.exists(tx):
    sys.exit("run mk_tuner_table_tracexec.py first (it writes results/tuner_618_tracexec.md)")
md.append("Tuner = `epass-tune` (the search driver: `forget`/`flip` search with the kernel verifier as oracle). Section A (the `tracexec` programs) was re-measured with the repository's `epass-tune` (no lifter option; the repository's driver searches programs with subprograms and `bpf_loop` callbacks); "
          "section B and the differential run below are the earlier measurement (merged tree; the build of that measurement had two additions, `--popt P --diff` and a `BESTPOPT` output line, and the `tracexec` search used a lifter option that the repository replaced by an analysis) and were not repeated with the repository's tools. "
          "Kernel for all searches: **6.18.66** (one worker, nice). Options: forget search `-b 300 -s 240` (tracexec) / `-b 400 -s 240` (cx), flips `--no-forget --flips 200 --no-loops`, forget+flips `-b 300 --flips 200`. "
          "`orig` = the program as compiled, loaded unchanged; `baseline` = ePass lift + re-encode with the `!phi` base pipeline and no forgetting; `tuned` = best accepted program found. 1,000,001 = limit reached. "
          "\"insns added\" = length of the tuned program minus length of the baseline program. The differential run and replay below were made on **6.12.120** where the original loads (earlier measurement).\n")
fixed = nofix = 0
md.append(open(tx).read().rstrip("\n") + "\n\nOver the 32 repaired programs: sites kept 2 or 3 (median 3), 74 to 91 loads per program (median 76.5), 31 to 55 s per program (median 39) on a shared guest. The 32 programs that are not repairable are the 8 debug builds: ePass refuses to compile them (`combined stack of a call chain could exceed 512 bytes`), as on 6.12.120 (`../../tracexec/results/table_repair.md`).\n")
# differential on 6.12
md.append("### Differential run on 6.12.120 (original vs repaired with the popt found on 6.18.66)\n")
md.append("The tracexec study's workload loader (`ytrun`: loads and attaches all 10 programs of the object, runs a fixed workload of 38 exec events incl. execveat and the 32-bit compat entry points, dumps the ring buffer: 120k lines; same comparison rules as there: loader comm and the racy STR_READ_FAILURE bit masked). "
          "On 6.12.120 the original loads. Run-time = `bpf_stats` run_time_ns/run_cnt of one workload run (shared guest, `kernel.bpf_stats_enabled` set to 1 for about one minute and back to 0; `sys_execve` n=31 calls per run, noisy).\n")
import subprocess
out = subprocess.run([sys.executable, "-I", f"{HERE}/mk_behaviour_table.py"], capture_output=True, text=True).stdout
md.append(out)
# ---------------- cx
md.append("\n## B. test_cls_redirect -O1 (accepted on 6.12.120 at 834,548, 1,000,001 on 6.18.66), and the reverse direction xdp_trafficgen -O1\n")
md.append("| program | mode | orig on 6.18 | baseline | tuned | ratio (baseline/tuned) | sites | flips | loads | search s | insns added | popt | status |")
md.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for mode, d_ in (("forget", "s_forget"), ("flips", "s_flips"), ("forget+flips", "s_combo")):
    for p in sorted(glob.glob(f"{T}/{d_}/*.txt")):
        if "progress" in p: continue
        d = parse(p); lab = os.path.basename(p)[:-4].split("__")[0].replace("c21-O1__", "").replace(".bpf.o", "")
        prog = os.path.basename(p)[:-4].split("__")[-1]
        bp = open(p).read(); m = re.search(r"^BESTPOPT\t(.*?)\tgopt", bp, re.M); popt = m.group(1) if m else ""
        ob, bb = n(d, "orig_processed"), n(d, "base_processed"); best = n(d, "best_processed")
        ok = d.get("best_ok") == "1"
        status = "accepted" if ok else ("original accepted; search kept the baseline" if d.get("orig_ok") == "1" else "no accepted program found")
        ratio = f"{bb/best:.2f}" if (ok and bb and best) else "-"
        added = (n(d, "best_insns") - n(d, "base_insns")) if (ok and n(d, "base_insns")) else None
        md.append(f"| {lab}/{prog} | {mode} | {fm(ob)} | {fm(bb)} | {fm(best) if ok else '-'} | {ratio} | {d.get('best_sites')} | {d.get('best_flips')} | {d.get('loads')} | {n(d,'search_wall_ms')/1000:.0f} | {added if added is not None else '-'} | `{popt[:90]}` | {status} |")
md.append("\nxdp_trafficgen -O1 (`xdp_redirect_update_port`) is accepted by 6.18.66 at 82 instructions (the reverse crossing: 1,000,001 on 6.12.120): there is nothing to repair on 6.18; the baseline (ePass re-encode) costs 94 and the search keeps at most the baseline (best 92 with flips). "
          "Differential test-run on 6.18 where the original loads (42 inputs, return value, packet and map contents): baseline and tuned `same=42/42`, `maps_same=1` (see `results/tune_raw/s_*/c21-O1__xdptools*.txt`, DIFF line).\n")
md.append("### Replay of the 6.18 result for test_cls_redirect on 6.12.120 (original loads there: 834,548 processed)\n")
md.append("```\n" + open(f"{R}/replay_cls_redirect_on_612_fixed.txt").read() + "```\n")
md.append("Reading: the popts found on 6.18 also load on 6.12 (598,844 and 616,535 processed against 834,548 for the original); `BPF_PROG_TEST_RUN` on 42 generated inputs gives the same return value, output packet and map contents (`maps_same=1`) for 42/42, "
          "and the same holds on 400 crafted GUE packets that reach 17 of the 27 metrics counters. "
          "**Correction:** an earlier version of this section reported `maps_same=0` for these replays and for the no-forget baseline. That was an artefact of the `--popt --diff` replay mode (the compiled program updated the maps of the object it was compiled from, not the ones that were dumped), not a property of the tuned program; the investigation is not included. "
          "Test-run time (sum over the inputs, best of 3 batches of 300 runs, ns): original 351 / 376, forget 361, forget+flip 367 (two replay runs; differences are within the run-to-run noise); every single run is far below the 20 ms limit (the tool skips the timing otherwise).\n")
open(f"{L}/results/tuner_618.md", "w").write("\n".join(md) + "\n")
print("ok", fixed, nofix)
