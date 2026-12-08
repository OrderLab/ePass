#!/usr/bin/env python3
"""Generate epass-core/src/passes/helper_contract.rs from a kernel source tree: for every helper id, the
argument checks and the return-value range that the helper's prototype and documented contract fix.

usage: gen_helper_contract.py <kernel source tree> <out.rs> [<report.tsv>]
(the checked-in table was generated from Linux 6.12.120)

A helper id can have several prototypes (one per program type family: `bpf_get_stack_proto_tp`,
`..._raw_tp`, ...). Every prototype that any `get_func_proto` switch returns for `case BPF_FUNC_<name>`,
plus `bpf_<name>_proto`, is collected, and a check is emitted only when it holds for **all** of them.

Arguments (`args`, one character per r1..r5):
  `p`  the argument must not be NULL: in every prototype its type is one of NONNULL below without
       PTR_MAYBE_NULL. Kinds the verifier also satisfies with a PTR_TO_BTF_ID (which may be NULL at run time
       and which helpers then check themselves) are excluded.
  `q`  as `p`, but some register type the verifier accepts there does not allow pointer arithmetic
       (CONST_PTR_TO_MAP, the socket types: `adjust_ptr_min_max_vals`), so the independent form of the check
       (on `p + z`) is not possible.
  `s`  a size that must be in [1, BPF_MAX_VAR_SIZ - 1] (ARG_CONST_SIZE in every prototype),
  `z`  a size in [0, BPF_MAX_VAR_SIZ - 1] (ARG_CONST_SIZE or ARG_CONST_SIZE_OR_ZERO in every prototype);
       `check_mem_size_reg` rejects any other size.
  `o`  nothing.

Return value (`ret`):
  `L<k>` [-MAX_ERRNO, value of argument k] (signed): the verifier assumes this range
         (`do_refine_retval_range`: smax = the size argument's bound, smin = -MAX_ERRNO), and the helper's
         documentation says "the length ... (at most the size argument), or a negative error".
  `E`    [-MAX_ERRNO, 0]: every prototype has `ret_type = RET_INTEGER`, the documentation of the helper says
         exactly "0 on success, or a negative error in case of failure." and every `return` statement in
         the body of every implementation (`BPF_CALL_n(<.func>, ...)`) is `0` or a negated errno constant.
         A helper whose body returns anything else (a call, a variable) is not covered, however its
         documentation reads.
  `-`    not covered (listed in the report with the reason).
"""
import re, sys, glob

if len(sys.argv) not in (3, 4):
    sys.exit(__doc__)
K, OUT = sys.argv[1], sys.argv[2]
REPORT = sys.argv[3] if len(sys.argv) == 4 else None

bpf_h = open(f"{K}/include/uapi/linux/bpf.h").read()
ids = {m.group(1): int(m.group(2)) for m in re.finditer(r"FN\((\w+), (\d+), ##ctx\)", bpf_h)}
version = "Linux " + ".".join(
    re.search(rf"^{k} = (\d+)", open(f"{K}/Makefile").read(), re.M).group(1) for k in ("VERSION", "PATCHLEVEL", "SUBLEVEL"))

# fixed facts of the verifier
vh = open(f"{K}/include/linux/bpf_verifier.h").read()
MAX_VAR_SIZ = eval(re.search(r"#define BPF_MAX_VAR_SIZ\s+\(([^)]*)\)", vh).group(1))
MAX_ERRNO = int(re.search(r"#define MAX_ERRNO\s+(\d+)", open(f"{K}/include/linux/err.h").read()).group(1))
ver = open(f"{K}/kernel/bpf/verifier.c").read()
refine = re.search(r"static int do_refine_retval_range\(.*?\n}\n", ver, re.S).group(0)
# the first case group of the switch: the helpers whose r0 gets smax = msize_max_value
grp = re.search(r"switch \(func_id\) \{(.*?)ret_reg->smax_value = meta->msize_max_value;", refine, re.S).group(1)
REFINED = set(re.findall(r"case BPF_FUNC_(\w+):", grp))
assert "ret_reg->smin_value = -MAX_ERRNO;" in refine

# helper documentation: name -> text of its Return paragraph
doc_ret = {}
for m in re.finditer(r"^ \* (?:\w[\w ]*?\*?\s*)bpf_(\w+)\(.*?\n(.*?)(?=^ \* (?:\w[\w ]*?\*?\s*)bpf_\w+\(|^ \*/)", bpf_h, re.S | re.M):
    name, body = m.group(1), m.group(2)
    r = re.search(r"^ \* \tReturn\n(.*?)(?:^ \*\n|\Z)", body, re.S | re.M)
    if r:
        doc_ret.setdefault(name, " ".join(l.strip(" *\t") for l in r.group(1).splitlines()).strip())

files = [p for p in glob.glob(f"{K}/**/*.c", recursive=True)
         if "/tools/" not in p and "/Documentation/" not in p and "/samples/" not in p]
protos = {}       # proto name -> dict(ret=, args={k: expr}, func=)
cases = {}        # helper name -> set of proto names returned for case BPF_FUNC_<name>
bodies = {}       # BPF_CALL function name -> body text
for p in files:
    try:
        t = open(p, errors="replace").read()
    except OSError:
        continue
    if "bpf_func_proto" not in t and "BPF_CALL_" not in t:
        continue
    for m in re.finditer(r"const struct bpf_func_proto (\w+)\s*=\s*\{(.*?)\n\};", t, re.S):
        name, body = m.group(1), m.group(2)
        d = {"args": {}, "ret": None, "func": None, "file": p[len(K) + 1:]}
        for a in re.finditer(r"\.arg(\d)_type\s*=\s*([^,]+),", body):
            d["args"][int(a.group(1))] = " ".join(a.group(2).split())
        r = re.search(r"\.ret_type\s*=\s*([^,]+),", body)
        d["ret"] = " ".join(r.group(1).split()) if r else None
        f = re.search(r"\.func\s*=\s*(\w+),", body)
        d["func"] = f.group(1) if f else None
        if name in protos and protos[name] != d:
            d["dup"] = True  # two different definitions under one name (config-dependent): not certain
        protos[name] = d
    for m in re.finditer(r"BPF_CALL_\d\((\w+)[^)]*\)\s*\{(.*?)\n\}", t, re.S):
        bodies.setdefault(m.group(1), []).append(m.group(2))
    # switch cases of get_func_proto functions: consecutive labels share the statements that follow them
    for m in re.finditer(r"((?:\s*case BPF_FUNC_\w+:)+)(.*?)(?=\n\s*case |\n\s*default:|\n\}\n)", t, re.S):
        names = re.findall(r"case BPF_FUNC_(\w+):", m.group(1))
        stmts = m.group(2)
        refs = set(re.findall(r"&(\w+)", stmts))
        for n in names:
            cases.setdefault(n, set()).update(refs)
            if "return" in stmts and not refs:
                cases.setdefault(n, set()).add("<call>")

NONNULL = {"ARG_CONST_MAP_PTR", "ARG_PTR_TO_MAP_KEY", "ARG_PTR_TO_MAP_VALUE", "ARG_PTR_TO_MEM",
           "ARG_PTR_TO_UNINIT_MEM", "ARG_PTR_TO_FIXED_SIZE_MEM", "ARG_PTR_TO_CTX", "ARG_PTR_TO_SPIN_LOCK",
           "ARG_PTR_TO_SOCK_COMMON", "ARG_PTR_TO_SOCKET", "ARG_PTR_TO_RINGBUF_MEM", "ARG_PTR_TO_FUNC",
           "ARG_PTR_TO_STACK", "ARG_PTR_TO_CONST_STR", "ARG_PTR_TO_TIMER", "ARG_KPTR_XCHG_DEST",
           "ARG_PTR_TO_DYNPTR"}
NO_ARITH = {"ARG_CONST_MAP_PTR", "ARG_PTR_TO_SOCK_COMMON", "ARG_PTR_TO_SOCKET"}
ERRNO_DOC = {"0 on success, or a negative error in case of failure."}


def kind(expr):
    if expr is None:
        return "o"
    parts = [x.strip() for x in expr.split("|")]
    if any(x == "PTR_MAYBE_NULL" or x.endswith("_OR_NULL") for x in parts):
        return "o"
    base = [x for x in parts if x.startswith("ARG_")]
    if len(base) != 1:
        return "o"
    b = base[0]
    if b in NONNULL:
        return "q" if b in NO_ARITH else "p"
    if b == "ARG_CONST_SIZE":
        return "s"
    if b == "ARG_CONST_SIZE_OR_ZERO":
        return "z"
    return "o"


def returns_only_errno(func):
    bs = bodies.get(func)
    if not bs or len(bs) != 1:
        return False, f"implementation {func} not found once"
    rets = re.findall(r"\breturn\b\s*(.*?);", bs[0], re.S)
    if not rets:
        return False, f"{func}: no return"
    for r in rets:
        r = " ".join(r.split())
        if r != "0" and not re.fullmatch(r"-E[A-Z0-9]+", r):
            return False, f"{func} returns '{r}'"
    return True, ""


rows, report = [], []
for name, i in sorted(ids.items(), key=lambda x: x[1]):
    if i == 0:
        continue
    pset = set(x for x in cases.get(name, set()) if x in protos)
    if f"bpf_{name}_proto" in protos:
        pset.add(f"bpf_{name}_proto")
    if not pset:
        report.append((i, name, "-----", "-", "no prototype found"))
        continue
    ps = [protos[x] for x in sorted(pset)]
    dup = any(p.get("dup") for p in ps)
    # arguments: the same kind in every prototype, else nothing
    args = ""
    for k in range(1, 6):
        ks = {kind(p["args"].get(k)) for p in ps}
        if ks <= {"p", "q"} and ks:
            args += "q" if "q" in ks else "p"
        elif ks <= {"s", "z"} and ks:
            args += "s" if ks == {"s"} else "z"
        else:
            args += "o"
    if dup:
        args = "ooooo"
    rets = {p["ret"] for p in ps}
    why = ""
    ret = "-"
    if dup:
        why = "two definitions of one prototype name"
    elif rets != {"RET_INTEGER"}:
        why = "ret_type " + "/".join(sorted(str(r) for r in rets))
    elif name in REFINED:
        sizes = {tuple(k for k in range(1, 6) if kind(p["args"].get(k)) in "sz") for p in ps}
        if len(sizes) == 1 and len(next(iter(sizes))) == 1:
            ret = f"L{next(iter(sizes))[0]}"
        else:
            why = "refined by the verifier but no unique size argument"
    elif doc_ret.get(name) in ERRNO_DOC:
        ok = True
        for p in ps:
            good, w = returns_only_errno(p["func"])
            if not good:
                ok, why = False, "documented 0/-errno but " + w
                break
        if ok:
            ret = "E"
    else:
        why = "documented: " + (doc_ret.get(name) or "(no Return paragraph)")[:100]
    report.append((i, name, args, ret, why, " ".join(sorted(pset))))
    if args != "ooooo" or ret != "-":
        rows.append((i, name, args, ret))

out = [f"//! Generated by `scripts/gen_helper_contract.py` from the helper prototypes of {version} (do not edit).",
       "//! Per helper id: the checks its prototype and documented contract fix, holding for every prototype the",
       "//! kernel has for that id. Arguments r1..r5: `p` not NULL, `q` not NULL (no pointer arithmetic on some accepted",
       "//! type), `s` size in [1, BPF_MAX_VAR_SIZ-1], `z` size in",
       "//! [0, BPF_MAX_VAR_SIZ-1], `o` none. Return: `E` in [-MAX_ERRNO, 0]; `L`k in [-MAX_ERRNO, argument k];",
       "//! `-` not covered. The script's docstring states the rules.",
       "",
       f"/// `BPF_MAX_VAR_SIZ` of {version}: a size argument at or above it is rejected by the verifier.",
       f"pub const MAX_VAR_SIZ: u64 = {MAX_VAR_SIZ:#x};",
       f"/// `MAX_ERRNO` of {version}.",
       f"pub const MAX_ERRNO: u64 = {MAX_ERRNO};",
       "",
       "/// `(helper id, argument checks of r1..r5, return rule)`, sorted by id.",
       "pub const HELPER_CONTRACT: &[(i32, [u8; 5], [u8; 2])] = &["]
for i, name, a, r in rows:
    rr = (r + " ")[:2] if r != "-" else "- "
    out.append(f"    ({i}, *b\"{a}\", *b\"{rr}\"), // {name}")
out += ["];", "",
        "/// Argument checks and return rule of helper `id` (none for an unlisted helper).",
        "pub fn contract(id: i32) -> ([u8; 5], [u8; 2]) {",
        "    match HELPER_CONTRACT.binary_search_by_key(&id, |e| e.0) {",
        "        Ok(k) => HELPER_CONTRACT.get(k).map_or((*b\"ooooo\", *b\"- \"), |e| (e.1, e.2)),",
        "        Err(_) => (*b\"ooooo\", *b\"- \"),",
        "    }",
        "}"]
open(OUT, "w").write("\n".join(out) + "\n")
if REPORT:
    with open(REPORT, "w") as f:
        f.write("id\tname\targs\tret\twhy_not_covered\tprototypes\n")
        for r in report:
            f.write("\t".join(str(x) for x in r) + "\n")
n_e = sum(1 for r in rows if r[3] == "E")
n_l = sum(1 for r in rows if r[3].startswith("L"))
n_p = sum(1 for r in rows if "p" in r[2] or "q" in r[2])
print(f"{version}: {len(ids)-1} helpers, {len(rows)} rows: {n_p} with non-NULL args, {n_e} errno returns, {n_l} length returns; refined: {sorted(REFINED)}", file=sys.stderr)
