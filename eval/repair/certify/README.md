# certify: certified guards

A guard that the repair loop inserts either never fires (it expresses a fact the verifier could not derive) or changes the
program. For a guard there is a mechanical check that does not trust the repair driver:

1. build the repaired program twice: with a benign trap block (`r0 = 0; exit`) and with a *poisoned* one, whose first instruction
   is a load through a constant null address (`epass-load --poison`), which every verifier rejects if the block is reachable;
2. give the poisoned variant to a sound analyser that is more precise than the target verifier: here a newer kernel, vanilla 7.2.8.
   If it accepts, it has proved the trap unreachable on every path, so the guard never fires and the benign variant behaves like the
   original;
3. load the benign variant on the old kernel (6.12.120 or 6.6.163); the poisoned variant must be rejected there.

The certificate is relative to the analyser's model of helpers and relocated constants, so the run also checks that the relocated
bytecode is identical on both kernels. If a certified guard ever fired on the old kernel, the old kernel's rejection would have been
correct; nothing unsafe can load either way. The protocol does not apply where no more precise analyser accepts the program.

Controls: (i) bound forced to 0: the poisoned variant must be rejected; (ii) the bound tightened just past what the analyser proves:
rejected; (iii) a non-null guard on a lookup that can return NULL: refused; (iv) a loop-counter narrowing: refused; and a guard
that really fires (tightened by one) is observed firing at run time and refused.

## Results

`results/certificates_merged.md` (the repository tree's tables; the name is kept): **6.12.120: 60 of 60** guard repairs of the version-induced
corpus, the original programs and the syncookie test certified, **6.6.163: 73 of 73** (64 on the merged tree; nine more loop loads), no
certificate refused, every control refused. The same run covers the loop repairs of the compiler matrix (6 of 17 guards certified, 11
not testable) and of BPFix (15 guards, none testable): where 7.2.8 rejects the original program there is no analyser verdict. Two
refusals met on the way were bugs in the repair driver: the planner counted a pointer constant twice on 6.x (a guard `idx > 95`
would have trapped valid indices 96 to 99), and a directive was applied in every function (the guard in the hash function of
`test_tcp_custom_syncookie`); the second had passed the differential test. Both are fixed. `results/may_goto_newer_kernel.md`: what the pipeline drops when a `may_goto` has two equal
edges, checked on 7.2.8. `results/controls_*.txt`: raw output of the named controls.

Caveats: the version-induced corpus is small (11 source programs on 6.12, mostly our own tests); the poison protocol certifies the
guards only, not the rest of the output; the `edge_eq` rewrite that replaces four null-check guards is argued, not certified.

## Running

    . eval/env.sh
    export EVAL_GUEST_CERT612=... EVAL_GUEST_CERT66=... EVAL_GUEST_ORACLE=...    # defaults are in scripts/common.sh
    S=repair/certify/scripts
    $S/stage-objects.sh                 # object copies below $EVAL_RAW/repair/certify (sha256 of the version-induced objects is checked)
    $S/pipeline.sh all                  # ship, loop (step 3), oracle logs + ranges + proof transfer (step 5), certificates (step 4), bytes (step 4b)
    # certificates for the loop repairs of the compiler matrix, BPFix and the original programs too: first run loop/scripts/run_jobs.sh (6.12.120,
    # and the original programs on 6.6.163), then CERTIFY_LOOP_RUN=<run name> CERTIFY_LOOP_RUN66=<6.6 run name> $S/pipeline.sh step4 (mk_certlist.py)
    $S/step7.sh                         # the original evaluation programs
    $S/controls.sh                      # the named controls
    # bytes of benign and poisoned variants on both kernels: guest/binpair2.py on bplist_<ver>.tsv on the analyser and the old guest
    python3 -I $S/cert_report.py; python3 -I $S/make_cert_md.py
    # may_goto: scan_may_goto.py, mk_mg_list.py, guest/mgcount.py, mg_testrun.sh, mg_table.py (probe/may_goto_budget.bpf.c)

Set codes in the raw files and scripts: `V` = version-induced corpus programs (`lists/vlist_*.tsv`: object path, program, sha256 of the
object, kind, cluster), `T` = original evaluation programs (`lists/tlist_*.tsv`), `syncookie` = the `test_tcp_custom_syncookie` rows
(`lists/xlist.tsv`; their loop output goes to `results/raw/x/xrep_<ver>.jsonl`, made with `guest/rep.py` on that list). The
analyser is any guest running vanilla 7.2.8 (`scripts/oracle.sh` forwards to it); it is used for loads and test runs only. The
poison option and the proof-transfer inputs (`--ranges`) belong to `$EPASS_LOAD`.

## Files

* `scripts/`: `common.sh`, `oracle.sh`, `ship.sh`, `pipeline.sh`, `mk_certlist.py`, `step7.sh`, `controls.sh`, `stage-objects.sh`, the report scripts, and
  the `may_goto` scripts.
* `guest/`: scripts that run in the guests (`rep.py` loop driver, `rep2.py` proof-transfer loop, `olog.py` level-2 logs on the analyser,
  `cert.py` the certificate runs, `binpair2.py` byte dumps, `collect.py`, `mgcount.py`, `bpfrun.py` a raw load/test-run helper).
* `lists/`: inputs of the pipeline (programs per kernel, test inputs).
* `probe/may_goto_budget.bpf.c`: hand-written `may_goto` probes.
* `results/`: the tables and the raw output of the named controls.
