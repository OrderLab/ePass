"""Parse guest veristat runs (results/raw/<cfg>.<flavor>.*) into per-program
records: verdict, verifier stats, final error message and class, and the
ePass outcome reported by the patched libbpf.
"""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


EVAL_ROOT = env("EVAL_ROOT")
OUT_MATRIX = _os.path.join(env("EVAL_RAW"), "repair", "matrix")      # everything this script writes (results/, results/raw/)
MATRIX_DIR = env("EVAL_MATRIX_DIR", _os.path.join(EVAL_ROOT, "corpus", "matrix"))    # known-good list, rejection table
MATRIX66_DIR = env("EVAL_MATRIX66_DIR", _os.path.join(MATRIX_DIR, "results-6.6"))

import csv, os, re

D = MATRIX_DIR
RAW = OUT_MATRIX + "/results/raw"
MYRAW = OUT_MATRIX + "/results/raw"

STAT_RE = re.compile(r"^(processed \d+ insns|insns processed \d+|verification time|stack depth|max_states_per_insn|"
                     r"Func#\d+|-- END PROG LOAD LOG|\s*$)")


def parse_faillog(path):
    """-> {(file, prog): [log lines]} (tail of the verifier log)"""
    logs, cur, key = {}, None, None
    if not os.path.exists(path):
        return logs
    hdr = re.compile(r"^PROCESSING (\S+?)/([^/,]+), DURATION US: \d+, VERDICT: (\w+), VERIFIER LOG:")
    stop = re.compile(r"^(File\s+Program|@@STDERR|@@OBJ|Done\.|-{10,})")
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        m = hdr.match(line)
        if m:
            key = (os.path.basename(m.group(1)), m.group(2))
            cur = logs.setdefault(key, [])
            continue
        if cur is not None and stop.match(line):
            cur, key = None, None
            continue
        if cur is not None:
            cur.append(line)
    return logs


def parse_trace(path):
    """-> {(file, prog): dict(epass=..., ein, eout, ereason, libbpf=[lines])}"""
    out, key = {}, None
    if not os.path.exists(path):
        return out
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        if line.startswith("@@P "):
            f, p = line[4:].split("/", 1)
            key = (f, p)
            out[key] = dict(epass="", ein="", eout="", ereason="", libbpf=[])
            continue
        if line.startswith("@@R "):
            key = None
            continue
        if key is None or not line.startswith("@@L "):
            continue
        msg = line[4:]
        rec = out[key]
        rec["libbpf"].append(msg)
        m = re.search(r"ePass (\d+) -> (\d+) instructions", msg)
        if m:
            rec["epass"], rec["ein"], rec["eout"] = "compiled", m.group(1), m.group(2)
        elif "ePass failed" in msg:
            rec["epass"] = "fallback"
            rec["ereason"] = rec["ereason"] or re.sub(r".*ePass failed \((.*)\), loading.*", r"\1", msg)
        elif "ePass rejected the program" in msg:
            rec["epass"] = "rejected"
        elif rec["epass"] == "" and msg.startswith("libbpf: Running ePass"):
            rec["epass"] = "ran"
        elif "ePass log for" in msg:
            pass
        elif rec["epass"] in ("ran",) and not msg.startswith("libbpf:") and not rec["ereason"]:
            rec["ereason"] = msg.strip()[:200]
    return out


INSN_RE = re.compile(r"^(\d+): \(([0-9a-f]{2})\)(.*)$")
STATE_RE = re.compile(r"^(from \d+ to \d+:|\d+: R\d+|\d+: safe|propagating|mark_precise|regs=|parent |last_idx|"
                      r"\s*(cur|old) state:|verification time|stack depth|insns processed|processed \d+ insns|"
                      r"max_states_per_insn|Func#|-- END|\s*$|[;]\s)")


def split_log(lines):
    """-> (failing_insn_text, [error message lines], is_verifier_log)"""
    body = [l for l in lines if l.strip()]
    last = -1
    for i, l in enumerate(body):
        if INSN_RE.match(l):
            last = i
    if last < 0:
        msgs = [l for l in body if not STAT_RE.match(l)]
        return "", msgs[:3], bool(msgs)
    is_ver = True
    msgs = []
    for l in body[last + 1:]:
        if STATE_RE.match(l) or l.startswith(";"):
            continue
        msgs.append(l)
    fi = re.sub(r"\s*;.*$", "", body[last])
    return fi, msgs[:3], is_ver


def final_error(lines):
    """Failing instruction + error message (compact one-line pieces)."""
    fi, msgs, _ = split_log(lines)
    return ([fi] if fi else []) + msgs


NORM = [
    (re.compile(r"\bR\d+\b"), "R?"),
    (re.compile(r"0x[0-9a-f]+"), "X"),
    (re.compile(r"-?\b\d+\b"), "N"),
    (re.compile(r"\(id=[^)]*\)"), ""),
]


def norm(msg):
    for r, s in NORM:
        msg = r.sub(s, msg)
    return msg.strip()


CLASSES = [
    ("env:helper_or_kfunc_unavailable", r"program of this type cannot use helper|unknown func|"
        r"calling kernel function .* is not allowed|kernel function .* (not found|is not allowed)|"
        r"cannot find|invalid kernel function|kfunc .* not found|Invalid name|helper call is not allowed"),
    ("too_large", r"BPF program is too large|too many states|The sequence of \d+ jumps is too complex"),
    ("stack_too_big", r"combined stack size|stack size of \d+ calls|Too large|stack depth \d+ exceeds|exceeds the max"),
    ("pkt_unbounded_math", r"math between pkt pointer and register with unbounded"),
    ("pkt_bad_access", r"invalid access to packet"),
    ("ptr_arith_unbounded", r"math between (map_value|fp|ctx|mem|sock).* pointer and register with unbounded|"
                            r"unbounded min value is not allowed|value .* makes .* pointer be out of bounds"),
    ("ptr_arith_prohibited", r"pointer arithmetic (on|with) .* prohibited|pointer arithmetic .* not allowed|"
                             r"R\d+ pointer arithmetic|bitwise operator .* on pointer|"
                             r"32-bit pointer arithmetic prohibited|pointer comparison prohibited"),
    ("map_value_oob", r"invalid access to map value|min value is outside of the allowed memory range|"
                      r"max value is outside of the allowed memory range|unbounded memory access"),
    ("mem_oob", r"invalid access to memory|invalid mem access 'mem|access beyond|"
                r"invalid read from stack|invalid write to stack|invalid variable-offset"),
    ("scalar_deref", r"invalid mem access 'scalar'|invalid mem access 'inv'"),
    ("null_deref", r"invalid mem access '.*_or_null'|'.*or_null' "),
    ("ctx_access", r"invalid bpf_context access|dereference of modified ctx ptr|"
                   r"invalid (narrower|wider)? ?(load|store)? ?ctx|ctx .* access|"
                   r"invalid access to ctx|invalid read from ctx"),
    ("uninit_stack", r"invalid indirect read from stack|invalid (size of )?read from stack.*uninit|"
                     r"uninitialized stack|indirect access to stack .* uninit"),
    ("uninit_reg", r"!read_ok"),
    ("helper_arg", r"type=.* expected=|R\d+ min value is negative|R\d+ unbounded memory access|"
                   r"invalid zero-sized read|R\d+ invalid zero-sized|"
                   r"(?:arg|R)\d+ .*(must be|expected|is not)|"
                   r"cannot pass .* to helper|has to be a constant|must be a known constant|"
                   r"invalid indirect access to stack"),
    ("infinite_loop", r"infinite loop detected|back-edge from insn|unreachable insn|jump out of range|"
                      r"loops are not allowed|jump into the middle"),
    ("ref_leak", r"Unreleased reference|reference .* leak|unreleased"),
    ("subprog_call", r"BPF_CALL|function calls are not allowed|cannot call|caller passes invalid args|"
                     r"global function|static subprogram|pseudo call|tail_calls are not allowed"),
    ("div_or_sdiv", r"div by zero|signed division"),
    ("insn_unsupported", r"unknown opcode|invalid BPF_ALU opcode|BPF_LDX uses reserved|"
                         r"invalid insn|unsupported|reserved fields"),
    ("btf_or_reloc", r"CO-RE relocation|invalid func info|func_info|line_info|BTF|btf"),
    ("may_goto/loop", r"may_goto|bpf_loop|loop"),
    ("ret_value", r"At program exit|R0 has (smin|value)|should have been in"),
]
CLASSES = [(n, re.compile(r)) for n, r in CLASSES]


def classify(err_lines, libbpf_lines):
    text = "\n".join(err_lines)
    for name, r in CLASSES:
        if text and r.search(text):
            return name
    if not text:
        lb = "\n".join(libbpf_lines)
        if "failed to resolve CO-RE relocation" in lb or "CO-RE" in lb:
            return "libbpf:core_reloc"
        if "failed to create map" in lb or "map '" in lb and "failed" in lb:
            return "libbpf:map"
        if "failed to find kernel BTF" in lb or "attach" in lb:
            return "libbpf:attach_target"
        if "missing BPF prog type" in lb:
            return "libbpf:prog_type"
        if "ePass rejected" in lb:
            return "epass:rejected"
        return "libbpf:other"
    return "other"


def load_run(cfg, flavor, raw=None):
    """cfg.flavor files under raw (default RAW; pass MYRAW for the runs of this evaluation)."""
    p = f"{raw or RAW}/{cfg}.{flavor}"
    if not os.path.exists(p + ".csv"):
        return None
    logs = parse_faillog(p + ".faillog")
    tr = parse_trace(p + ".trace")
    if flavor == "stock" and os.path.exists(p + ".trace2"):
        tr = parse_trace(p + ".trace2")
    res = {}
    for r in csv.DictReader(open(p + ".csv")):
        key = (r["file_name"], r["prog_name"])
        t = tr.get(key, dict(epass="", ein="", eout="", ereason="", libbpf=[]))
        rec = dict(cfg=cfg, flavor=flavor, file=key[0], prog=key[1], verdict=r["verdict"],
                   insns=r["total_insns"], states=r["total_states"], peak_states=r["peak_states"],
                   size=r["prog_size"], stack=r["stack_depth"], duration=r["duration"],
                   prog_type=r["prog_type"], epass=t["epass"], ein=t["ein"], eout=t["eout"],
                   ereason=t["ereason"], err="", err_class="")
        if r["verdict"] == "failure":
            lines = logs.get(key, [])
            fi, msgs, is_ver = split_log(lines)
            rec["kind"] = "verifier" if is_ver else "load"
            rec["fail_insn"] = fi
            rec["msg"] = " | ".join(msgs)
            fe = ([fi] if fi else []) + msgs
            rec["err"] = " | ".join(fe)[-400:]
            lb = [l for l in t["libbpf"] if "ePass" not in l]
            rec["err_class"] = classify(fe, lb)
            if not fe:
                rec["err"] = " | ".join(l for l in lb if "failed" in l or "error" in l.lower())[-400:]
            rec["log"] = lines
        res[key] = rec
    return res
