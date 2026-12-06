#!/usr/bin/env python3
"""btf_flip.py: flip the linkage (static <-> global) of named BPF functions inside the .BTF section of an object file.

The linkage of a bpf-to-bpf subprogram that the verifier uses is the `vlen` field of its BTF_KIND_FUNC entry
(0 = static, 1 = global). The patcher rewrites that 32-bit `info` word in place: the file size and every other byte
stay the same (checked after writing). One more byte may be touched: libbpf marks a global function with hidden or
internal ELF visibility as static before the load (mark_btf_static); when asked to make such a function global the
patcher clears the visibility bits (st_other) of its symbol so that libbpf does not undo the flip.

usage:
  btf_flip.py --list OBJ                          table of functions: section, size, BTF linkage, visibility, calls, proto check
  btf_flip.py OBJ -o OUT --global f1,f2 --static g1
  btf_flip.py --selftest
exit status 0 on success; 2 if a named function is not found, is not a subprogram, or the post-write check fails.
"""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


# work directory of the linkage runs: work/ (variant objects, job lists, batches) and results/ (inventory, raw verdicts, summaries)
Z = _os.path.join(env("EVAL_RAW"), "repair", "linkage")
EVAL_OBJS = env("EVAL_OBJS")

import argparse, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import elfbtf as E


class FlipError(Exception):
    pass


def flip(src, dst, to_global=(), to_static=(), keep_hidden=False):
    """write dst = src with the named functions' BTF linkage changed. Returns a list of change records."""
    o = E.parse(src)
    data = bytearray(o.data)
    changes = []
    seen_ids = {}
    for f in o.funclist:
        if f.btf_id:
            seen_ids.setdefault(f.btf_id, []).append(f.name)
    for names, want in ((to_global, 1), (to_static, 0)):
        for n in names:
            f = o.by_name.get(n)
            if f is None or f.linkage is None:
                raise FlipError("function %r not found with BTF func_info in %s" % (n, src))
            if f.is_entry:
                raise FlipError("%r is a program entry point, not a subprogram" % n)
            if len(seen_ids[f.btf_id]) > 1:
                raise FlipError("BTF FUNC of %r is shared with %s" % (n, seen_ids[f.btf_id]))
            pos = f.linkage_pos
            info, = struct.unpack_from("<I", data, pos)
            old = info & 0xFFFF
            if old != f.linkage:
                raise FlipError("inconsistent linkage for %s" % n)
            new_info = (info & ~0xFFFF) | want
            struct.pack_into("<I", data, pos, new_info)
            changes.append(dict(name=n, pos=pos, old=old, new=want, kind="btf"))
            # visibility: only when making a global-bound, hidden function global
            if want == 1 and f.bind != 0 and (f.other & 3) in (1, 2) and not keep_hidden:
                sp = f.sym_pos + 5  # st_other byte
                data[sp] = data[sp] & ~3
                changes.append(dict(name=n, pos=sp, old=f.other, new=data[sp], kind="st_other"))
    with open(dst, "wb") as fh:
        fh.write(data)
    # post-write check: same size, only recorded bytes differ, BTF still parses with the expected linkage
    a, b = o.data, bytes(data)
    if len(a) != len(b):
        raise FlipError("size changed")
    allowed = set()
    for c in changes:
        allowed.update(range(c["pos"], c["pos"] + (4 if c["kind"] == "btf" else 1)))
    diff = [i for i in range(len(a)) if a[i] != b[i]]
    if any(i not in allowed for i in diff):
        raise FlipError("unexpected byte change")
    o2 = E.parse(dst)
    for names, want in ((to_global, 1), (to_static, 0)):
        for n in names:
            if o2.by_name[n].linkage != want:
                raise FlipError("verification of %s failed" % n)
    for f in o.funclist:
        if f.name not in set(to_global) | set(to_static):
            if o2.by_name[f.name].linkage != f.linkage:
                raise FlipError("collateral change in %s" % f.name)
    return changes


def fix_nameless_args(src, dst):
    """Make a BTF that the 6.12 kernel refuses ("FUNC x type_id=N Invalid arg#1", clang -O0 output with anonymous FUNC_PROTO parameters)
    loadable, in place: every parameter of a FUNC_PROTO that belongs to a BTF_KIND_FUNC and has name_off == 0 gets the name_off of the function's
    own name (any existing valid identifier will do, the kernel only requires a non-empty valid name). File size and everything else unchanged.
    Returns the number of parameters patched."""
    o = E.parse(src)
    if o.btf is None:
        raise FlipError("no BTF")
    data = bytearray(o.data)
    n = 0
    pos = []
    for t in o.btf.types[1:]:
        if t["kind"] != E.K_FUNC:
            continue
        fname_off = struct.unpack_from("<I", o.data, o.btf.base + t["pos"])[0]
        proto = o.btf.types[t["size_type"]]
        if proto["kind"] != E.K_FUNC_PROTO:
            continue
        for i, (name_off, _tid) in enumerate(proto["extra"]):
            if name_off == 0:
                p = o.btf.base + proto["pos"] + 12 + 8 * i
                struct.pack_into("<I", data, p, fname_off)
                pos.append(p)
                n += 1
    with open(dst, "wb") as fh:
        fh.write(data)
    diff = [i for i in range(len(data)) if data[i] != o.data[i]]
    allowed = set()
    for p in pos:
        allowed.update(range(p, p + 4))
    if any(i not in allowed for i in diff):
        raise FlipError("unexpected byte change")
    return n


def list_funcs(path, out=sys.stdout):
    o = E.parse(path)
    print("%-32s %-14s %6s %-7s %-4s %-6s %5s %4s %-6s %s" % ("function", "section", "insns", "linkage", "bind", "vis", "calls", "refs", "role",
                                                           "proto-as-global"), file=out)
    for f in o.funclist:
        print("%-32s %-14s %6d %-7s %-4s %-6s %5d %4d %-6s %s" % (
            f.name[:32], f.sec[:14], f.insns, E.LINK_NAMES.get(f.linkage, "?"), {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}.get(f.bind, "?"),
            {0: "DEF", 1: "INTERN", 2: "HIDDEN", 3: "PROT"}[f.other & 3], f.ncall, f.nref, "entry" if f.is_entry else "sub",
            "ok" if f.proto_ok else (f.proto_why or "n/a")), file=out)


def selftest():
    import subprocess, tempfile, shutil
    here = os.path.dirname(os.path.abspath(__file__))
    work = os.path.join(here, "..", "work", "sanity")
    src = os.path.join(work, "san.bpf.o")
    if not os.path.exists(src):
        print("compile %s first (see tools/test_sanity.sh)" % src, file=sys.stderr)
        return 2
    tmp = tempfile.mkdtemp()
    ok = True
    o = E.parse(src)
    want = {f.name: f.linkage for f in o.funclist}
    assert want == {"sfn": 0, "gfn": 1, "hfn": 1, "prog": 1}, want
    # 1. flip sfn -> global, gfn -> static (hfn stays)
    dst = os.path.join(tmp, "a.o")
    ch = flip(src, dst, to_global=["sfn"], to_static=["gfn"])
    o2 = E.parse(dst)
    got = {f.name: f.linkage for f in o2.funclist}
    exp = {"sfn": 1, "gfn": 0, "hfn": 1, "prog": 1}
    print("selftest flip sfn->global gfn->static:", "ok" if got == exp else "FAIL %s" % got, "changes", [(c["name"], c["kind"], c["old"], c["new"]) for c in ch])
    ok &= got == exp
    # 2. hidden -> global also clears visibility
    dst = os.path.join(tmp, "b.o")
    ch = flip(src, dst, to_global=["hfn"])
    o3 = E.parse(dst)
    f = o3.by_name["hfn"]
    print("selftest hidden: effective linkage before", E.effective_linkage(o.by_name["hfn"]), "after", E.effective_linkage(f), "other", f.other,
          "->", "ok" if E.effective_linkage(f) == 1 else "FAIL")
    ok &= E.effective_linkage(f) == 1
    # 3. involution: flip twice gives back the original bytes
    dst1 = os.path.join(tmp, "c.o")
    dst2 = os.path.join(tmp, "d.o")
    flip(src, dst1, to_global=["sfn"])
    flip(dst1, dst2, to_static=["sfn"])
    same = open(src, "rb").read() == open(dst2, "rb").read()
    print("selftest involution (static->global->static is byte-identical):", "ok" if same else "FAIL")
    ok &= same
    # 4. errors: entry point, unknown name
    for bad in (["prog"], ["nosuch"]):
        try:
            flip(src, os.path.join(tmp, "e.o"), to_global=bad)
            print("selftest error case", bad, "FAIL (no error)")
            ok = False
        except FlipError as e:
            print("selftest error case", bad, "ok:", e)
    # 5. --fix-nameless-args on a clang -O0 object whose BTF the 6.12 kernel refuses (compiler matrix, c21-O0): only parameter name_off fields change
    q = _os.path.join(EVAL_OBJS, "c21-O0", "st__loop6.bpf.o")
    if os.path.exists(q):
        dst = os.path.join(tmp, "f.o")
        n = fix_nameless_args(q, dst)
        same_size = os.path.getsize(q) == os.path.getsize(dst)
        print("selftest fix-nameless-args: patched %d parameters, size unchanged: %s -> %s" % (n, same_size, "ok" if n > 0 and same_size else "FAIL"))
        ok &= n > 0 and same_size
    shutil.rmtree(tmp)
    print("SELFTEST", "PASS" if ok else "FAIL")
    return 0 if ok else 2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("obj", nargs="?")
    ap.add_argument("-o", "--out")
    ap.add_argument("--global", dest="to_global", default="")
    ap.add_argument("--static", dest="to_static", default="")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--keep-hidden", action="store_true")
    ap.add_argument("--fix-nameless-args", action="store_true", help="give anonymous FUNC_PROTO parameters a name so that the kernel accepts the BTF (clang -O0)")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.list:
        list_funcs(a.obj)
        return 0
    if not a.obj or not a.out:
        ap.error("need OBJ and -o OUT")
    if a.fix_nameless_args:
        n = fix_nameless_args(a.obj, a.out)
        print("patched %d nameless parameters" % n)
        return 0
    try:
        ch = flip(a.obj, a.out, [x for x in a.to_global.split(",") if x], [x for x in a.to_static.split(",") if x], a.keep_hidden)
    except FlipError as e:
        print("error:", e, file=sys.stderr)
        return 2
    for c in ch:
        print("%s %s @%#x %d -> %d" % (c["kind"], c["name"], c["pos"], c["old"], c["new"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
