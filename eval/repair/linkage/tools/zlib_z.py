"""Shared helpers of this evaluation: object lookup, variant creation, batch directories, guest transfer."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


# work directory of the linkage runs: work/ (variant objects, job lists, batches) and results/ (inventory, raw verdicts, summaries)
Z = _os.path.join(env("EVAL_RAW"), "repair", "linkage")
EVAL_OBJS = env("EVAL_OBJS")

import csv, hashlib, json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import elfbtf as E, btf_flip, inventory


GSSH = _os.path.join(env("EVAL_ROOT"), "kernels", "gssh")


def obj_path(setname, name):
    if setname == "matrix_extra":
        return inventory.matrix_extra_path(name)
    for d in inventory.SETS[setname]:
        p = os.path.join(d, name)
        if os.path.exists(p):
            return p
    raise FileNotFoundError((setname, name))


def read_programs():
    return list(csv.DictReader(open(Z + "/results/inventory_programs.csv")))


def read_functions():
    return list(csv.DictReader(open(Z + "/results/inventory_functions.csv")))


def vname(setname, objname, glist=(), slist=()):
    """file name of a variant (base object when no flips)"""
    if not glist and not slist:
        return "%s~%s" % (setname, objname)
    tag = hashlib.md5(("%s|%s|G%s|S%s" % (setname, objname, ",".join(sorted(glist)), ",".join(sorted(slist)))).encode()).hexdigest()[:8]
    base = objname[:-2] if objname.endswith(".o") else objname
    return "%s~%s.%s.o" % (setname, base[:60], tag)


def make_variant(vardir, setname, objname, glist=(), slist=()):
    os.makedirs(vardir, exist_ok=True)
    name = vname(setname, objname, glist, slist)
    dst = os.path.join(vardir, name)
    if os.path.exists(dst):
        return name
    src = obj_path(setname, objname)
    if not glist and not slist:
        with open(src, "rb") as a, open(dst, "wb") as b:
            b.write(a.read())
    else:
        btf_flip.flip(src, dst, list(glist), list(slist))
    return name


def gssh(guest, cmd, **kw):
    return subprocess.run([GSSH, guest, cmd], capture_output=True, text=True, **kw)


def read_jsonl(path):
    out = []
    for l in open(path):
        l = l.strip()
        if l:
            out.append(json.loads(l))
    return out


WORK_LIMIT = 2e8   # insns scanned by the check_max_stack_depth walk above which a variant is NOT loaded (see PROGRESS.md: uninterruptible kernel loop)


def call_work(vardir, variant, prog):
    import callpaths
    o = E.parse(os.path.join(vardir, variant))
    return callpaths.tree_work(o, prog)
