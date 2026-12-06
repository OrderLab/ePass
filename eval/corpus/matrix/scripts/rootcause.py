#!/usr/bin/env python3
"""Assign a root-cause cluster to every rejected / object-error row of results/matrix.csv.
-> results/rootcause.csv (row + cause) and stdout table (cause x cfg)."""
import csv, collections, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import D, MAIN_ORDER, RUN
import parse_runs as P

R = f"{D}/results"

_INSN = re.compile(r"^(\d+): \(([0-9a-f]{2})\) ([rw])(\d+) (\S*?)= (.*?)(?:\s{2,};.*)?$")


def divmod_defined(r):
    """True when a register that feeds the failing instruction was produced by BPF_DIV/BPF_MOD
    (walk the logged instructions backwards through copies and arithmetic)."""
    S = set(re.findall(r"\bR(\d+)\b", r["msg"]))
    m = re.match(r"\d+: \([0-9a-f]{2}\) [rw](\d+) [^=]*?= ([rw])(\d+)", r["fail_insn"] or "")
    if m:
        S.add(m.group(1))
        S.add(m.group(3))
    for l in reversed(r.get("_log", [])):
        m = _INSN.match(l)
        if not m:
            continue
        n, op, w, d, aop, rest = m.groups()
        if d not in S:
            continue
        if aop in ("%", "/", "s%", "s/"):
            return True
        mm = re.match(r"[rw](\d+)\b", rest)
        if aop == "":
            if mm:
                S.add(mm.group(1))
            else:
                S.discard(d)
        elif mm:
            S.add(mm.group(1))
    return False


_EQ = re.compile(r"^\d+: \((?:1d|5d)\) if r(\d+) (?:==|!=) r(\d+) goto")


def zero_reg_cmp(r):
    """the log contains a register-register JEQ/JNE whose second register is shown as the constant 0
    (the NULL test is `if p == rZero`, which 6.12 does not treat as a null check)"""
    for l in r.get("_log", []):
        m = _EQ.match(l)
        if m and re.search(r"R%s_?w?=0(?:\s|$)" % m.group(2), l):
            return True
    return False


RULES = [  # (cause, predicate(row))
    # K25 exists only in the 6.6 run (c21-O0 built with the 6.6 tree's non-const helper declarations)
    ("K25 header artifact (6.6 run only): -O0 emits `callx` for helpers (libbpf < 1.4 helper pointers are not const)",
     lambda r: RUN == "6.6" and r["cfg"] == "c21-O0" and "unknown opcode 8d" in r["msg"]),
    ("K01 O0 CO-RE not lowered (r=<imm>; load [r+0])",
     lambda r: r["cfg"] in ("c21-O0", "c21-O0h") and "invalid mem access 'scalar'" in r["msg"]),
    ("K02 BTF-less object (-O0/-Oz: anonymous FUNC_PROTO args / lost extern BTF)",
     lambda r: r["status"] == "objerr" or "valid bpf_map" in r["msg"] and r["cfg"] in ("c21-O0", "c21-O0h", "c21-Oz")
     or "missing btf func_info" in r["msg"] or "has to have BTF" in r["msg"]),
    ("K19 range of BPF_DIV/BPF_MOD result not tracked (6.12 verifier; 7.2.8 tracks it)",
     lambda r: r["cfg"] not in ("c21-O0", "c21-O0h") and divmod_defined(r) and re.search(
         r"unbounded min value|unbounded memory access|makes .* pointer be out of bounds|outside of the allowed memory range", r["msg"]) is not None),
    ("K21 NULL check written as `if p == rZero` (register known to be 0): not a null check on 6.12 (7.2.8 handles it)",
     lambda r: ("or_null" in r["msg"] or "Possibly NULL pointer passed" in r["msg"]) and zero_reg_cmp(r)),
    ("K24 global function returning void / an arena pointer (6.12: `doesn't return scalar`; 7.2.8 accepts both)",
     lambda r: "doesn't return scalar" in r["msg"]),
    ("K18 global (non-static) function not inlined: argument/return checks (void* / nullable ptr args; same btf.c logic in 7.2.8)",
     lambda r: re.search(r"get_set_sk_priority|mem_or_null expected=", r["msg"]) is not None
     or (not r["cfg"].startswith("gcc") and "Caller passes invalid args" in r["msg"])),
    ("K22 arena fetch-and/or/xor atomics at -O0 (result kept; x86 JIT has no arena support for them, same in 7.2.8)",
     lambda r: "BPF_ATOMIC stores into" in r["msg"] and "arena" in r["msg"]),
    ("K20 gcc: map-value pointer idioms the verifier cannot bound (ptr+ptr, accesses at the object end, pointer index)",
     lambda r: r["cfg"].startswith("gcc") and (
         "pointer += pointer" in r["msg"]
         or re.search(r"invalid access to map value( pointer)?, value_size=(\d+) off=\2\b", r["msg"]) is not None
         or "either use unsigned index" in r["msg"]
         or re.search(r"invalid access to map value.*outside of the allowed memory range", r["msg"]) is not None)),
    ("K23 combined stack of main + callees over 512 bytes (6.12 has no x86 private stack; 7.2.8 does)",
     lambda r: "combined stack size" in r["msg"]),
    ("K03 return value range lost (R0 at exit)", lambda r: "should have been in" in r["msg"]),
    ("K09 pointer-to-bool idiom (p | -p) applied to a pointer (gcc)",
     lambda r: r["cfg"].startswith("gcc") and re.match(r"\d+: \(4f\) r\d+ \|= r\d+", r["fail_insn"] or "") is not None
     and ("pointer" in r["msg"])),
    ("K04 pointer + unbounded scalar (map_value/fp/ctx)",
     lambda r: re.search(r"math between .* pointer and register with unbounded min value", r["msg"]) is not None),
    ("K05 packet access bound lost",
     lambda r: "invalid access to packet" in r["msg"] or "makes pkt pointer be out of bounds" in r["msg"]),
    ("K06 'unbounded memory access' (index/size not bounded)",
     lambda r: "unbounded memory access" in r["msg"]),
    ("K07 helper size/arg min value negative", lambda r: "min value is negative" in r["msg"]),
    ("K08 bit-ops / narrow arithmetic on pointers (gcc stack realign, pointer masking)",
     lambda r: re.search(r"bitwise operator .* on pointer prohibited|N-bit pointer arithmetic prohibited|32-bit pointer", r["msg"]) is not None
     or "32-bit pointer arithmetic prohibited" in r["msg"] or re.search(r"\d+-bit pointer arithmetic", r["msg"]) is not None),
    ("K10 stack spill/fill pattern (gcc)",
     lambda r: "invalid read from stack" in r["msg"] or "invalid size of register fill" in r["msg"]
     or ("invalid mem access 'scalar'" in r["msg"] and r["cfg"].startswith("gcc"))),
    ("K11 verification complexity (jump/insn limits, jump range)",
     lambda r: "jumps is too complex" in r["msg"] or "too large" in r["msg"] or "cannot be patched" in r["msg"]),
    ("K12 uninitialised register read (loop-carried / speculative)", lambda r: "!read_ok" in r["msg"]),
    ("K13 loop not proven finite (state repeats)", lambda r: "infinite loop detected" in r["msg"]),
    ("K14 NULL check elided before trusted-pointer helper", lambda r: "Possibly NULL pointer passed" in r["msg"]),
    ("K15 feature-gated codegen (arena atomics: misaligned / addr-space cast missing)",
     lambda r: "misaligned access" in r["msg"]),
    ("K16 BTF/prog-type/arg-type issues (gcc BTF, kfunc/arg types)",
     lambda r: re.search(r"expected=|pointer type STRUCT|must point to scalar|doesn't have|Caller passes invalid|release kfunc|invalid func unknown|at the time of BPF_LD_ABS|At callback return|invalid bpf_context access", r["msg"]) is not None),
    ("K17 map-in-map / map creation failure (loader)",
     lambda r: r["status"] == "loaderr" or "valid bpf_map" in r["msg"]),
]


def cause(r):
    for name, f in RULES:
        if f(r):
            return name
    return "K99 other"


def main():
    rows = [r for r in csv.DictReader(open(f"{R}/matrix.csv")) if r["status"] in ("reject", "loaderr", "objerr")]
    runs = {cfg: P.load_run(cfg, "stock") for cfg in {r["cfg"] for r in rows}}
    for r in rows:
        v = runs[r["cfg"]].get((r["obj"], r["prog"]))
        r["_log"] = (v or {}).get("log", [])
        r["cause"] = cause(r)
        del r["_log"]
    with open(f"{R}/rootcause.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    def table(sub, title):
        causes = sorted({r["cause"] for r in sub})
        cfgs = [c for c in MAIN_ORDER if any(r["cfg"] == c for r in sub)]
        print(f"## {title}")
        print("cause".ljust(78), " ".join(c.rjust(6) for c in cfgs), "total  programs(unique)  objs")
        for c in causes:
            cc = collections.Counter(r["cfg"] for r in sub if r["cause"] == c)
            objs = {r["obj"] for r in sub if r["cause"] == c}
            progs = {(r["obj"], r["prog"]) for r in sub if r["cause"] == c}
            print(c[:78].ljust(78), " ".join(str(cc.get(x, 0)).rjust(6) for x in cfgs), str(sum(cc.values())).rjust(5), str(len(progs)).rjust(8), str(len(objs)).rjust(8))
        print()
    table([r for r in rows if r["status"] == "reject"], "verifier rejections (status=reject)")
    table([r for r in rows if r["status"] != "reject"], "libbpf load errors / unopenable objects (status=loaderr|objerr)")


if __name__ == "__main__":
    main()
