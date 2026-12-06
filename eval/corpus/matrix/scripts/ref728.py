"""Helpers: the 7.2.8 run's data for the same (cfg,obj,prog) and whether the bytecode is identical.

This run (6.12) is read from $WORK/results; the 7.2.8 run from $MATRIX_REF728_RESULTS, the results directory of the
same pipeline run with MATRIX_RUN=7.2 (matrix.csv, rootcause.csv, funcs.csv, ...)."""
import csv, collections, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import D as _W, env  # noqa: E402
Q = f"{_W}/results"
D = env("MATRIX_REF728_RESULTS")

def load_funcs(path):
    ent, text = {}, collections.defaultdict(list)
    for r in csv.DictReader(open(path)):
        ent[(r["cfg"], r["obj"], r["func"])] = (r["section"], int(r["insns"]), r["sha1"])
        if r["section"] == ".text":
            text[(r["cfg"], r["obj"])].append((r["func"], r["sha1"]))
    return ent, {k: tuple(sorted(v)) for k, v in text.items()}

_cache = {}
def data():
    if _cache: return _cache
    _cache["dm"] = {(r["cfg"], r["obj"], r["prog"]): r for r in csv.DictReader(open(f"{D}/matrix.csv"))}
    _cache["drc"] = {(r["cfg"], r["obj"], r["prog"]): r for r in csv.DictReader(open(f"{D}/rootcause.csv"))}
    _cache["dent"], _cache["dtext"] = load_funcs(f"{D}/funcs.csv")
    _cache["qent"], _cache["qtext"] = load_funcs(f"{Q}/funcs.csv")
    return _cache

def same_code(cfg, obj, prog):
    """True/False if both builds exist and the entry function + shared .text subprograms are bytewise equal;
    None if one of the builds has no such function."""
    d = data()
    a, b = d["dent"].get((cfg, obj, prog)), d["qent"].get((cfg, obj, prog))
    if a is None or b is None: return None
    return a[2] == b[2] and d["dtext"].get((cfg, obj), ()) == d["qtext"].get((cfg, obj), ())

def d_status(cfg, obj, prog):
    """7.2.8 verdict for the same (cfg,obj,prog): ok | reject | loaderr | objerr | compile_fail | missing | None (not in the 7.2.8 known-good set)"""
    r = data()["dm"].get((cfg, obj, prog))
    return r["status"] if r else None
