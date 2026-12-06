#!/usr/bin/env python3
"""Guest-side driver: run veristat over a directory of objects.

usage: vrun.py <veristat> <objdir> <outprefix> [--filter F] [--epass]
               [--per-prog] [--tail N] [--no-pass2]
Writes <outprefix>.csv (veristat CSV, merged), <outprefix>.trace (libbpf
INFO/WARN lines; with the ePass-flavoured veristat the lines carry "@@L " and
"@@P file/prog" markers; the stock veristat writes none), <outprefix>.faillog (verbose re-run of failing
programs: "PROCESSING ..." header + the last N lines of each verifier log,
streamed so that multi-MB logs are never stored) and <outprefix>.crash.
Objects are processed in chunks; a chunk that crashes or times out is
retried object by object; an object that still fails is recorded in
<outprefix>.crash.
--filter F : file with "obj.bpf.o/prog" lines (veristat -f @F); only those
             objects are loaded and only those programs processed.
--per-prog : second pass runs one veristat process per failing program so
             that libbpf stderr lines can be attributed to the program
             (written as "@@P obj/prog" + "@@L ..." lines to <outprefix>.trace2).
"""
import collections, csv, io, os, subprocess, sys, tempfile

FIELDS = "file,prog,verdict,duration,insns,states,peak_states,prog_size,stack,prog_type"
CHUNK = 25
TIMEOUT = 900


def run(vs, objs, extra, env, timeout):
    cmd = ["nice", "-n", "19", vs, "-o", "csv", "-e", FIELDS] + extra + objs
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout,
                           errors="replace")
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        return -9, "", "TIMEOUT"


def verbose_run(vs, objpath, progs, env, tail, timeout):
    """Run veristat -v on @objpath for @progs; return (blocks, stderr_lines, rc)
    where blocks = [(header_line, [tail lines])]."""
    args = []
    for pn in progs:
        args += ["-f", f"{os.path.basename(objpath)}/{pn}"]
    cmd = ["nice", "-n", "19", vs, "-v"] + args + [objpath]
    errf = tempfile.TemporaryFile("w+")
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=errf, env=env,
                         text=True, errors="replace", bufsize=1 << 16)
    blocks, cur, hdr = [], None, None
    import threading
    killer = threading.Timer(timeout, p.kill)
    killer.start()
    try:
        for line in p.stdout:
            line = line.rstrip("\n")
            if line.startswith("PROCESSING ") and "VERIFIER LOG:" in line:
                if hdr is not None:
                    blocks.append((hdr, list(cur)))
                hdr, cur = line, collections.deque(maxlen=tail)
            elif hdr is not None and (line.startswith("File ") and "Program" in line):
                blocks.append((hdr, list(cur)))
                hdr, cur = None, None
            elif hdr is not None:
                cur.append(line)
        if hdr is not None:
            blocks.append((hdr, list(cur)))
        p.wait()
    finally:
        killer.cancel()
    errf.seek(0)
    err_lines = [l.rstrip("\n") for l in errf]
    errf.close()
    return blocks, err_lines, p.returncode


def main():
    vs, objdir, outp = sys.argv[1:4]
    flt = None
    epass = "--epass" in sys.argv
    per_prog = "--per-prog" in sys.argv
    pass2 = "--no-pass2" not in sys.argv
    tail = int(sys.argv[sys.argv.index("--tail") + 1]) if "--tail" in sys.argv else 60
    if "--filter" in sys.argv:
        flt = sys.argv[sys.argv.index("--filter") + 1]
    env = dict(os.environ)
    env.pop("LIBBPF_ENABLE_EPASS", None)
    env["VERISTAT_TRACE"] = "1" if "veristat-epass" in vs or "compat" in vs else "0"
    if epass:
        env["LIBBPF_ENABLE_EPASS"] = "1"
    if "--popt" in sys.argv:
        env["LIBBPF_EPASS_POPT"] = sys.argv[sys.argv.index("--popt") + 1]
    if "--gopt" in sys.argv:
        env["LIBBPF_EPASS_GOPT"] = sys.argv[sys.argv.index("--gopt") + 1]
    objs = sorted(os.path.join(objdir, f) for f in os.listdir(objdir) if f.endswith(".o"))
    want_progs = None
    if flt:
        lines = [l.strip() for l in open(flt) if l.strip()]
        want = {l.split("/")[0] for l in lines}
        want_progs = collections.defaultdict(set)
        for l in lines:
            o, p = l.split("/", 1)
            want_progs[o].add(p)
        objs = [o for o in objs if os.path.basename(o) in want]
    extra = ["-f", "@" + flt] if flt else []
    rows, trace, crashes = [], [], []
    header = None

    def absorb(out, err):
        nonlocal header
        r = list(csv.reader(io.StringIO(out)))
        if r:
            header = r[0]
            rows.extend(r[1:])
        trace.append(err)

    for i in range(0, len(objs), CHUNK):
        chunk = objs[i:i + CHUNK]
        rc, out, err = run(vs, chunk, extra, env, TIMEOUT * 4)
        if rc == 0:
            absorb(out, err)
            continue
        for o in chunk:
            rc, out, err = run(vs, [o], extra, env, TIMEOUT)
            if rc == 0:
                absorb(out, err)
            else:
                crashes.append(f"{os.path.basename(o)} rc={rc}")
                trace.append(err)
        print(f"chunk {i}: retried individually", file=sys.stderr, flush=True)
    with open(outp + ".csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header or FIELDS.split(","))
        w.writerows(rows)
    with open(outp + ".trace", "w") as f:
        f.write("".join(trace))
    with open(outp + ".crash", "w") as f:
        f.write("\n".join(crashes))
    fails = [(r[0], r[1]) for r in rows if len(r) > 2 and r[2] == "failure"]
    print(f"pass1: {len(rows)} programs, {len(fails)} failures, {len(crashes)} crashed objects", flush=True)
    # objects that produced no row at all (open/prepare failure): record why
    have = {r[0] for r in rows if r}
    with open(outp + ".openfail", "w") as f:
        for o in objs:
            bn = os.path.basename(o)
            if bn in have:
                continue
            cmd = ["nice", "-n", "19", vs, "-v"] + extra + [o]
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=TIMEOUT, errors="replace")
                txt = (p.stderr + "\n" + p.stdout).splitlines()
            except subprocess.TimeoutExpired:
                txt = ["TIMEOUT"]
            keep = [l for l in txt if (l.startswith("libbpf") and ("fail" in l or "error" in l.lower() or "not found" in l))
                    or l.startswith("Failed")]
            f.write(f"@@O {bn}\n" + "\n".join(keep[:12]) + "\n")
    if not pass2:
        return
    # second pass: verbose logs of failures
    by_obj = collections.defaultdict(list)
    for fn, pn in fails:
        by_obj[fn].append(pn)
    env["VERISTAT_LOG_TAIL"] = str(tail)
    with open(outp + ".faillog", "w") as f, open(outp + ".trace2", "w") as t2:
        for fn, progs in sorted(by_obj.items()):
            groups = [[p] for p in progs] if per_prog else [progs]
            for grp in groups:
                try:
                    blocks, err_lines, rc = verbose_run(vs, os.path.join(objdir, fn), grp, env, tail, TIMEOUT)
                except Exception as e:  # noqa
                    f.write(f"@@OBJ {fn}\n@@EXC {e}\n")
                    continue
                f.write(f"@@OBJ {fn}\n")
                for hdr, lines in blocks:
                    f.write(hdr + "\n")
                    f.write("\n".join(lines) + "\n")
                f.write("File  Program\n")  # terminator for parse_faillog
                f.write("@@STDERR\n")
                f.write("\n".join(l for l in err_lines if l.startswith("@@") or "ePass" in l) + "\n")
                if per_prog:
                    t2.write(f"@@P {fn}/{grp[0]}\n")
                    for l in err_lines:
                        if l.startswith("@@L "):
                            t2.write(l + "\n")
                        elif l.startswith("libbpf") or "ePass" in l:
                            t2.write("@@L " + l + "\n")
                    t2.write(f"@@R {fn}/{grp[0]} {rc}\n")
    print(f"done: {len(rows)} programs, {len(fails)} failures, {len(crashes)} crashed objects")


if __name__ == "__main__":
    main()
