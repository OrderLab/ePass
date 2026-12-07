"""Shared analysis code for the cost-across-kernels tables. Run with python3 -I.
Data: $EVAL_COST_WORK/across/raw/<set>.<guest>.csv (veristat csv from the stock static loader) and .faillog
(last lines of every failing verifier log), written by run-set.sh. Tables are written under results/ next to scripts/.
Environment (see eval/env.sh and cost/README.md): EVAL_RAW or EVAL_COST_WORK, EVAL_OBJS, EVAL_COST_SETS, EVAL_BCF_OBJS."""
import csv, collections, os, re, struct, sys, hashlib, statistics


def env(name, default=None):
    v = os.environ.get(name) or default
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


HERE = os.path.dirname(os.path.abspath(__file__))
L = os.path.normpath(os.path.join(HERE, ".."))                 # cost/across-kernels: results/ is written here
W = os.environ.get("EVAL_COST_WORK") or os.path.join(env("EVAL_RAW"), "cost")
R = f"{W}/across/raw"                                           # raw loader output (large, not committed)
SETS = os.environ.get("EVAL_COST_SETS") or os.path.join(env("EVAL_OBJS"), "cost-sets")
KERN = [("6.6.163", "g66"), ("6.12.120", "g612a"), ("6.18.66", "g618"), ("7.2.8", "g728")]
KSHORT = ["6.6", "6.12", "6.18", "7.2.8"]
# host directory of each object set (make-sets.sh builds cx/ and tracexec/ from the corpus object trees)
SETDIR = {
    "bcf": os.environ.get("EVAL_BCF_OBJS") or os.path.join(env("EVAL_OBJS"), "bcf"),
    "ref": f"{SETS}/ref",
    "cx": f"{SETS}/cx",
    "tracexec": f"{SETS}/tracexec",
    "o1": os.path.join(env("EVAL_OBJS"), "c21-O1"),
}
LIMIT = 1000000
HDR = re.compile(r"^PROCESSING (?:.*/)?([^/]+?\.o)/(.+?), DURATION US: (\d+), VERDICT: (\w+)")


def classify(msg):
    m = msg.lower()
    if "bpf program is too large" in m or "jumps is too complex" in m or "is too complex" in m:
        return "cplx"
    if "infinite loop" in m:
        return "loop"
    return "rej"


def parse_faillog(path):
    """-> {(file, prog): msg} from the last lines of every failing log"""
    out = {}
    if not os.path.exists(path):
        return out
    cur, buf = None, []

    def flush():
        if cur is None:
            return
        lines = [l for l in buf if l.strip()]
        msg = ""
        idx = [i for i, l in enumerate(lines) if l.startswith("verification time")]
        if idx and idx[-1] > 0:
            msg = lines[idx[-1] - 1]
        elif lines:
            msg = lines[-1]
        out[cur] = msg.strip()

    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        m = HDR.match(line)
        if m:
            flush()
            cur, buf = (m.group(1), m.group(2)), []
        elif line.startswith("@@OBJ") or line.startswith("File  Program"):
            flush()
            cur, buf = None, []
        elif cur is not None:
            buf.append(line)
    flush()
    return out


_cache = {}


def load(setname, g):
    """-> {(file, prog): dict(st, verdict, insns, states, dur, size, ptype, msg)}; st in ok/cplx/loop/rej/noload"""
    key = (setname, g)
    if key in _cache:
        return _cache[key]
    fl = parse_faillog(f"{R}/{setname}.{g}.faillog")
    rows = {}
    for r in csv.DictReader(open(f"{R}/{setname}.{g}.csv")):
        k = (r["file_name"], r["prog_name"])
        d = dict(verdict=r["verdict"], insns=int(r["total_insns"] or 0), states=int(r["total_states"] or 0),
                 dur=int(r["duration"] or 0), size=int(r["prog_size"] or 0), ptype=r["prog_type"], msg="")
        if r["verdict"] == "success":
            d["st"] = "ok"
        elif k in fl:
            d["msg"] = fl[k]
            d["st"] = classify(fl[k])
            # libbpf-level failures that still produce a block are not expected; keep as rej
        else:
            d["st"] = "noload"
        rows[k] = d
    _cache[key] = rows
    return rows


# ---------------------------------------------------------------- ELF helpers (static back-edge detection, bytecode hash)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "..", "..", "lib"))
import elfprogs as E


def funcs_bytes(path):
    data = open(path, "rb").read()
    secs = E._sections(data)
    out = {}
    for s in secs:
        if s["type"] != 2:
            continue
        strs = secs[s["link"]]
        for i in range(s["size"] // 24):
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", data, s["offset"] + i * 24)
            if (st_info & 0xF) != 2 or st_size == 0 or st_shndx == 0 or st_shndx >= len(secs):
                continue
            sec = secs[st_shndx]
            out[E._cstr(data, strs["offset"] + st_name)] = (sec["name"], data[sec["offset"] + st_value: sec["offset"] + st_value + st_size])
    return out


def backedges(code):
    n = 0
    for i in range(0, len(code) // 8):
        op, regs, off, imm = struct.unpack_from("<BBhi", code, i * 8)
        cls = op & 7
        if cls == 5 and op not in (0x85, 0x95):
            if off < 0:
                n += 1
        elif cls == 6:
            if op == 0x06 and imm < 0:
                n += 1
            elif op != 0x06 and off < 0:
                n += 1
    return n


_ocache = {}


def has_pcall(code):
    for i in range(0, len(code) // 8):
        op, regs, off, imm = struct.unpack_from("<BBhi", code, i * 8)
        if op == 0x85 and (regs >> 4) == 1:
            return True
    return False


def prog_info(setname, obj, prog, rule="refined"):
    """-> (has_backedge, bytecode_hash) for a program, static.
    rule 'refined' (used here): back-edge in the program function, or, if the program function or any .text function contains a bpf-to-bpf call
    (src_reg = 1), in any .text function of the object (those may be reachable). rule 'S' = the static back-edge rule: program function plus every .text
    function of the object whether called or not (over-counts: objects often carry .text functions the program never calls)."""
    k = (setname, obj)
    if k not in _ocache:
        try:
            _ocache[k] = funcs_bytes(f"{SETDIR[setname]}/{obj}")
        except Exception:
            _ocache[k] = {}
    f = _ocache[k]
    if prog not in f:
        return (None, None)
    be = backedges(f[prog][1])
    sub = hashlib.sha1(f[prog][1])
    texts = [(n, c) for n, (sec, c) in sorted(f.items()) if sec == ".text" and n != prog]
    use_text = rule == "S" or has_pcall(f[prog][1]) or any(has_pcall(c) for n, c in texts)
    if use_text:
        for name, code in texts:
            be += backedges(code)
            sub.update(code)
    return (be > 0, sub.hexdigest()[:12])


def cfg_has_cycle(code):
    """True if the intraprocedural CFG of one function (bytes) has a cycle (iterative Tarjan; calls fall through, exit ends)."""
    n = len(code) // 8
    ins = [struct.unpack_from("<BBhi", code, i * 8) for i in range(n)]
    succ = [[] for _ in range(n)]
    i = 0
    while i < n:
        op, regs, off, imm = ins[i]
        cls = op & 7
        nxt = i + (2 if op == 0x18 else 1)
        if cls in (5, 6):
            if op == 0x95:
                pass
            elif op == 0x85:
                if nxt < n: succ[i].append(nxt)
            elif op == 0x05 or (cls == 6 and op == 0x06):
                t = i + 1 + (imm if cls == 6 else off)
                if 0 <= t < n: succ[i].append(t)
            else:
                if nxt < n: succ[i].append(nxt)
                t = i + 1 + off
                if 0 <= t < n: succ[i].append(t)
        elif nxt < n:
            succ[i].append(nxt)
        i = nxt
    index = {}; low = {}; stack = []; onst = set(); idx = 0
    for root in range(n):
        if root in index: continue
        work = [(root, 0)]
        while work:
            v, pi = work.pop()
            if pi == 0:
                index[v] = low[v] = idx; idx += 1; stack.append(v); onst.add(v)
            done = True
            for k in range(pi, len(succ[v])):
                w = succ[v][k]
                if w not in index:
                    work.append((v, k + 1)); work.append((w, 0)); done = False; break
                elif w in onst:
                    low[v] = min(low[v], index[w])
            if done:
                if low[v] == index[v]:
                    members = []
                    while True:
                        w = stack.pop(); onst.discard(w); members.append(w)
                        if w == v: break
                    if len(members) > 1 or v in succ[v]:
                        return True
                if work:
                    u = work[-1][0]
                    low[u] = min(low[u], low[v])
    return False


def prog_loop(setname, obj, prog):
    """-> True if the CFG of the program function (or of any .text function when calls exist) has a cycle; None if unknown"""
    k = (setname, obj)
    if k not in _ocache:
        prog_info(setname, obj, prog)
    f = _ocache[k]
    if prog not in f:
        return None
    if cfg_has_cycle(f[prog][1]):
        return True
    texts = [(n, c) for n, (sec, c) in sorted(f.items()) if sec == ".text" and n != prog]
    if has_pcall(f[prog][1]) or any(has_pcall(c) for n, c in texts):
        return any(cfg_has_cycle(c) for n, c in texts)
    return False


def pct(v, p):
    v = sorted(v)
    if not v:
        return float("nan")
    k = (len(v) - 1) * p
    lo = int(k)
    hi = min(lo + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)


def dist(v):
    if not v:
        return dict(n=0)
    return dict(n=len(v), p10=pct(v, .1), p25=pct(v, .25), med=pct(v, .5), p75=pct(v, .75), p90=pct(v, .9), min=min(v), max=max(v),
                same=sum(1 for x in v if abs(x - 1) < 1e-9))
