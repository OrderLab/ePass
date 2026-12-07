#!/usr/bin/env python3
"""Guest-side driver for this evaluation: load (object, program) jobs with the stock veristat, one JSON line per job.

usage: zrun.py <veristat> <vardir> <jobs.tsv> <out.jsonl> [--tail N] [--chunk N] [--no-pass2]

jobs.tsv : variant_file<TAB>prog<TAB>jobid          (variant_file is a file name inside <vardir>)
Pass 1   : veristat -o csv over chunks of variant files with a filter file (default log level: verdict + insns processed).
Pass 2   : for every failure, veristat -v on that program only; the verifier log is streamed, the last N lines are kept
           together with every line that mentions Validating/Func#/Caller passes/arg#/global function/callback.
Each line of <out.jsonl>: {job, variant, prog, verdict, insns, states, peak, dur_us, stack, ptype, tail, key, err}
Runs under nice; single threaded. Objects that crash veristat are retried one by one and recorded with verdict 'crash'.
"""
import csv, io, json, os, re, subprocess, sys, tempfile, threading, collections, time

CHUNK_TIMEOUT = 900     # a chunk that takes longer is retried file by file
FILE_TIMEOUT = 300      # per-file limit in the retry; a file that exceeds it is recorded as verdict "crash" with err rc=-9 TIMEOUT
FIELDS = "file,prog,verdict,duration,insns,states,peak_states,prog_size,stack,prog_type"
KEY = re.compile(r"Validating|Func#|Caller passes|arg#|Arg#|global function|callback|not allowed|doesn't return|Global function|"
                 r"BPF program is too large|too many|E2BIG|limit|processed|invalid|exceeded|jumps|is global and assumed")


def run(vs, files, extra, timeout):
    cmd = ["nice", "-n", "19", vs, "-o", "csv", "-e", FIELDS] + extra + files
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -9, "", "TIMEOUT"


def verbose_run(vs, path, prog, tail, timeout, level=None):
    cmd = ["nice", "-n", "19", vs, "-v"] + (["-l", str(level)] if level else []) + ["-f", "%s/%s" % (os.path.basename(path), prog), path]
    errf = tempfile.TemporaryFile("w+")
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=errf, text=True, errors="replace", bufsize=1 << 16)
    last = collections.deque(maxlen=tail)
    key = []
    vnames = set()
    nglob = 0
    inlog = False
    killer = threading.Timer(timeout, p.kill)
    killer.start()
    n = 0
    try:
        for line in p.stdout:
            line = line.rstrip("\n")
            if line.startswith("PROCESSING ") and "VERIFIER LOG:" in line:
                inlog = True
                last.clear()
                key = []
                continue
            if inlog and line.startswith("File ") and "Program" in line:
                inlog = False
                continue
            if inlog:
                n += 1
                last.append(line[:400])
                if line.startswith("Validating "):
                    vnames.add(line[11:].split("()")[0])
                elif line.endswith("is global and assumed valid."):
                    nglob += 1
                if KEY.search(line) and len(key) < 400 and not re.match(r"^\d+: \(", line):
                    key.append(line[:300])
        p.wait()
    finally:
        killer.cancel()
    errf.seek(0)
    errl = [l.rstrip("\n")[:300] for l in errf]
    btf_err = any("Error loading .BTF into kernel" in l or "BTF is optional" in l for l in errl)
    err = errl[-20:]
    errf.close()
    return list(last), key, err, p.returncode, n, vnames, nglob, btf_err


def main():
    vs, vardir, jobs_path, outp = sys.argv[1:5]
    tail = int(sys.argv[sys.argv.index("--tail") + 1]) if "--tail" in sys.argv else 40
    chunk = int(sys.argv[sys.argv.index("--chunk") + 1]) if "--chunk" in sys.argv else 20
    pass2 = "--no-pass2" not in sys.argv
    validated = "--validated" in sys.argv     # for successful jobs: re-run at log level 2 and record which functions were validated as global
    jobs = [l.rstrip("\n").split("\t") for l in open(jobs_path) if l.strip()]
    byvar = collections.OrderedDict()
    for v, p, j in jobs:
        byvar.setdefault(v, []).append((p, j))
    res = {}
    t0 = time.time()
    names = list(byvar)

    def absorb(out):
        r = list(csv.reader(io.StringIO(out)))
        if not r:
            return 0
        h = r[0]
        for row in r[1:]:
            d = dict(zip(h, row))
            res[(d["file_name"], d["prog_name"])] = d
        return len(r) - 1

    crashed = {}
    for i in range(0, len(names), chunk):
        ch = names[i:i + chunk]
        flt = tempfile.NamedTemporaryFile("w", suffix=".flt", delete=False)
        for v in ch:
            for p, j in byvar[v]:
                flt.write("%s/%s\n" % (v, p))
        flt.close()
        rc, out, err = run(vs, [os.path.join(vardir, v) for v in ch], ["-f", "@" + flt.name], CHUNK_TIMEOUT)
        os.unlink(flt.name)
        if rc == 0:
            absorb(out)
        else:
            for v in ch:
                flt = tempfile.NamedTemporaryFile("w", suffix=".flt", delete=False)
                for p, j in byvar[v]:
                    flt.write("%s/%s\n" % (v, p))
                flt.close()
                rc, out, err = run(vs, [os.path.join(vardir, v)], ["-f", "@" + flt.name], FILE_TIMEOUT)
                os.unlink(flt.name)
                if rc == 0:
                    absorb(out)
                else:
                    crashed[v] = "rc=%s %s" % (rc, err[-200:].replace("\n", " "))
        print("pass1 %d/%d files, %.0fs" % (min(i + chunk, len(names)), len(names), time.time() - t0), file=sys.stderr, flush=True)
    outf = open(outp, "w")
    nfail = 0
    for v in names:
        for p, j in byvar[v]:
            d = res.get((v, p))
            rec = dict(job=j, variant=v, prog=p)
            if d is None:
                rec.update(verdict="crash" if v in crashed else "norow", err=crashed.get(v, ""))
            else:
                rec.update(verdict=d["verdict"], insns=d["total_insns"], states=d["total_states"], peak=d["peak_states"],
                           dur_us=d["duration"], stack=d["stack_depth"], ptype=d["prog_type"])
            if pass2 and rec["verdict"] != "success":
                nfail += 1
                tl, key, err, rc, n, vn, ng, be = verbose_run(vs, os.path.join(vardir, v), p, tail, 1800)
                rec.update(tail=tl, key=key, err=err, rc=rc, loglines=n, btf_err=be)
            if validated and rec["verdict"] == "success":
                tl, key, err, rc, n, vn, ng, be = verbose_run(vs, os.path.join(vardir, v), p, 3, 1800, level=2)
                rec["btf_err"] = be
                rec["validated"] = sorted(vn)
                rec["n_global_calls"] = ng
                rec["loglines"] = n
            outf.write(json.dumps(rec) + "\n")
            outf.flush()
    print("done: %d jobs, %d not successful, %.0fs" % (len(jobs), nfail, time.time() - t0), file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
