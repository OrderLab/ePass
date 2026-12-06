"""Minimal ELF64 + BTF + BTF.ext reader for BPF objects (no dependencies).

Used by the linkage patcher (btf_flip.py), the inventory (inventory.py) and the job builders.

Object model (parse(path) -> Obj):
  obj.secs      : list of dict(name, type, flags, offset, size, link, info, entsize)
  obj.syms      : list of dict(name, bind, type, other, shndx, value, size)
  obj.btf       : Btf or None
  obj.funcs     : list of Func (one per BTF FUNC that has a func_info record, i.e. every non-inlined function)
  obj.calls     : list of Call(kind 'call'|'ref', caller (Func or None), target (Func or None), sec, off)
  obj.progs     : names of functions that are program entry points (not in .text), see Func.is_entry

Linkage values (BTF_KIND_FUNC vlen): 0 static, 1 global, 2 extern.
"""
import struct

BTF_MAGIC = 0xEB9F
KIND_NAMES = {0: "VOID", 1: "INT", 2: "PTR", 3: "ARRAY", 4: "STRUCT", 5: "UNION", 6: "ENUM", 7: "FWD", 8: "TYPEDEF",
              9: "VOLATILE", 10: "CONST", 11: "RESTRICT", 12: "FUNC", 13: "FUNC_PROTO", 14: "VAR", 15: "DATASEC",
              16: "FLOAT", 17: "DECL_TAG", 18: "TYPE_TAG", 19: "ENUM64"}
K_INT, K_PTR, K_ARRAY, K_STRUCT, K_UNION, K_ENUM, K_FWD, K_TYPEDEF, K_VOLATILE, K_CONST, K_RESTRICT, K_FUNC, K_FUNC_PROTO, \
    K_VAR, K_DATASEC, K_FLOAT, K_DECL_TAG, K_TYPE_TAG, K_ENUM64 = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19
MODIFIERS = (K_TYPEDEF, K_VOLATILE, K_CONST, K_RESTRICT, K_TYPE_TAG)
LINK_NAMES = {0: "static", 1: "global", 2: "extern"}


def cstr(buf, off):
    end = buf.index(b"\0", off)
    return buf[off:end].decode(errors="replace")


class Btf:
    """Parsed BTF blob. types[i] for i>=1 are dicts; types[0] is void."""

    def __init__(self, data, base):
        # base: file offset of the BTF blob inside the object (so that patches can be applied in place)
        self.data = data
        self.base = base
        magic, ver, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from("<HBBIIIII", data, 0)
        if magic != BTF_MAGIC:
            raise ValueError("bad BTF magic %#x" % magic)
        self.hdr_len, self.type_off, self.type_len, self.str_off, self.str_len = hdr_len, type_off, type_len, str_off, str_len
        self.strs = data[hdr_len + str_off: hdr_len + str_off + str_len]
        self.types = [dict(kind=0, name="", info_off=None, vlen=0, kflag=0, size_type=0, extra=None)]
        p = hdr_len + type_off
        end = p + type_len
        while p < end:
            name_off, info, st = struct.unpack_from("<III", data, p)
            kind = (info >> 24) & 0x1F
            vlen = info & 0xFFFF
            kflag = info >> 31
            t = dict(kind=kind, name=cstr(self.strs, name_off) if name_off else "", info_off=p + 4, vlen=vlen,
                     kflag=kflag, size_type=st, extra=None, pos=p)
            p += 12
            if kind == K_INT:
                p += 4
            elif kind == K_ARRAY:
                t["extra"] = struct.unpack_from("<III", data, p)  # elem type, index type, nelems
                p += 12
            elif kind in (K_STRUCT, K_UNION):
                p += 12 * vlen
            elif kind == K_ENUM:
                p += 8 * vlen
            elif kind == K_ENUM64:
                p += 12 * vlen
            elif kind == K_FUNC_PROTO:
                t["extra"] = [struct.unpack_from("<II", data, p + 8 * i) for i in range(vlen)]  # (name_off, type)
                p += 8 * vlen
            elif kind == K_VAR:
                p += 4
            elif kind == K_DATASEC:
                p += 12 * vlen
            elif kind == K_DECL_TAG:
                t["extra"] = struct.unpack_from("<i", data, p)[0]  # component idx
                p += 4
            elif kind in (K_PTR, K_FWD, K_TYPEDEF, K_VOLATILE, K_CONST, K_RESTRICT, K_FUNC, K_FLOAT, K_TYPE_TAG):
                pass
            else:
                raise ValueError("unknown BTF kind %d at %#x" % (kind, p))
            self.types.append(t)
        # decl tags attached to (target type id, component idx)
        self.tags = {}
        for i, t in enumerate(self.types):
            if t["kind"] == K_DECL_TAG:
                self.tags.setdefault((t["size_type"], t["extra"]), []).append(t["name"])

    def skip_mods(self, tid):
        """follow modifiers (typedef, const, volatile, restrict, type_tag); return type dict"""
        for _ in range(64):
            t = self.types[tid]
            if t["kind"] in MODIFIERS:
                tid = t["size_type"]
                continue
            return t
        return self.types[0]

    def str_at(self, off):
        return cstr(self.strs, off) if off else ""

    def type_str(self, tid, depth=0):
        """short C-like description of a type id"""
        t = self.types[tid]
        k = t["kind"]
        if k == 0:
            return "void"
        if k in (K_INT, K_FLOAT):
            return t["name"]
        if k == K_PTR:
            return self.type_str(t["size_type"], depth + 1) + "*"
        if k in (K_STRUCT, K_UNION, K_ENUM, K_ENUM64, K_FWD):
            return KIND_NAMES[k].lower() + " " + t["name"]
        if k in (K_TYPEDEF,):
            return t["name"]
        if k in (K_CONST, K_VOLATILE, K_RESTRICT, K_TYPE_TAG):
            return KIND_NAMES[k].lower() + " " + self.type_str(t["size_type"], depth + 1)
        if k == K_ARRAY:
            return self.type_str(t["extra"][0], depth + 1) + "[%d]" % t["extra"][2]
        if k == K_FUNC_PROTO:
            return "fnproto"
        return KIND_NAMES.get(k, "?")


def resolve_size_ok(btf, tid):
    """mirror of kernel __btf_resolve_size success condition (type has a size)"""
    for _ in range(32):
        t = btf.types[tid]
        k = t["kind"]
        if k in (K_INT, K_STRUCT, K_UNION, K_ENUM, K_FLOAT, K_ENUM64, K_PTR):
            return True
        if k in MODIFIERS:
            tid = t["size_type"]
            continue
        if k == K_ARRAY:
            tid = t["extra"][0]
            continue
        return False
    return False


def global_proto_check(btf, func_tid):
    """Would btf_prepare_func_args() (6.12) accept this FUNC as a *global* function?
    Returns (ok, reason). reason is '' if ok, else a short code. Mirrors kernel/bpf/btf.c (6.12.120): at most 5 args,
    scalar (int/enum) return, each arg an int/enum or a pointer whose pointee has a resolvable size
    (void*, pointer to forward declaration or to a function type are refused), no struct/float by value."""
    f = btf.types[func_tid]
    proto = btf.types[f["size_type"]]
    if proto["kind"] != K_FUNC_PROTO:
        return False, "bad_proto"
    args = proto["extra"]
    if len(args) > 5:
        return False, "nargs>5"
    rt = btf.skip_mods(proto["size_type"]) if proto["size_type"] else btf.types[0]
    if rt["kind"] not in (K_INT, K_ENUM, K_ENUM64):
        return False, "ret_" + KIND_NAMES.get(rt["kind"], "?").lower()
    for i, (noff, atid) in enumerate(args):
        t = btf.skip_mods(atid) if atid else btf.types[0]
        if t["kind"] == K_PTR:
            if not resolve_size_ok(btf, t["size_type"]):
                pt = btf.skip_mods(t["size_type"]) if t["size_type"] else btf.types[0]
                # a ptr to struct bpf_dynptr FWD or arg:ctx/arg:trusted tags are also fine for the kernel;
                # report as arg_ptr_<kind>, the caller may check the tags
                tags = btf.tags.get((func_tid, i), [])
                if any(x.startswith("arg:") for x in tags):
                    continue
                return False, "arg_ptr_" + KIND_NAMES.get(pt["kind"], "?").lower()
            continue
        if t["kind"] in (K_INT, K_ENUM, K_ENUM64):
            continue
        return False, "arg_byval_" + KIND_NAMES.get(t["kind"], "?").lower()
    return True, ""


class Func:
    def __init__(self):
        self.name = ""
        self.sec = ""
        self.shndx = 0
        self.off = 0          # byte offset in section
        self.size = 0
        self.bind = 0
        self.other = 0
        self.btf_id = 0
        self.linkage = None   # BTF linkage
        self.linkage_pos = None  # file offset of the 4-byte info word of the BTF type (to patch)
        self.nargs = 0
        self.proto_ok = None
        self.proto_why = ""
        self.is_entry = False
        self.ncall = 0        # pseudo-call instructions targeting this function
        self.nref = 0         # PSEUDO_FUNC references (callbacks)
        self.callers = []     # names of calling functions, one entry per call
        self.callees = set()  # names of functions this one calls/refs

    @property
    def insns(self):
        return self.size // 8


class Obj:
    pass


def parse(path):
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not ELF64 LE: " + path)
    o = Obj()
    o.path = path
    o.data = data
    e_shoff, = struct.unpack_from("<Q", data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    secs = []
    for i in range(e_shnum):
        name, typ, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        secs.append(dict(name_off=name, type=typ, flags=flags, offset=offset, size=size, link=link, info=info,
                         entsize=entsize))
    shstr = secs[e_shstrndx]
    for s in secs:
        s["name"] = cstr(data, shstr["offset"] + s["name_off"])
    o.secs = secs
    byname = {s["name"]: i for i, s in enumerate(secs)}
    o.btf = None
    o.btf_sec = None
    if ".BTF" in byname:
        s = secs[byname[".BTF"]]
        o.btf_sec = s
        o.btf = Btf(data[s["offset"]: s["offset"] + s["size"]], s["offset"])
    syms = []
    o.symtab = None
    for i, s in enumerate(secs):
        if s["type"] == 2:
            o.symtab = i
            strs = secs[s["link"]]
            for j in range(s["size"] // 24):
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                    "<IBBHQQ", data, s["offset"] + j * 24)
                syms.append(dict(name=cstr(data, strs["offset"] + st_name), bind=st_info >> 4, type=st_info & 0xF,
                                 other=st_other, shndx=st_shndx, value=st_value, size=st_size,
                                 pos=s["offset"] + j * 24))
    o.syms = syms
    # relocations: shndx of target section -> {offset: (symidx, type)}
    rel = {}
    for i, s in enumerate(secs):
        if s["type"] == 9 and s["info"] < len(secs):
            m = rel.setdefault(s["info"], {})
            for j in range(s["size"] // 16):
                r_off, r_info = struct.unpack_from("<QQ", data, s["offset"] + j * 16)
                m[r_off] = (r_info >> 32, r_info & 0xFFFFFFFF)
    o.rel = rel
    # functions: symbols STT_FUNC with size
    funcs = {}
    for sy in syms:
        if sy["type"] == 2 and sy["size"] and 0 < sy["shndx"] < len(secs):
            f = Func()
            f.name, f.shndx, f.off, f.size, f.bind, f.other = sy["name"], sy["shndx"], sy["value"], sy["size"], sy["bind"], sy["other"]
            f.sec = secs[f.shndx]["name"]
            f.sym_pos = sy["pos"]
            funcs[(f.shndx, f.off)] = f
    o.funcs_by_pos = funcs
    # BTF.ext func_info -> link function to BTF FUNC type
    o.ext_ok = False
    if ".BTF.ext" in byname and o.btf:
        s = secs[byname[".BTF.ext"]]
        ext = data[s["offset"]: s["offset"] + s["size"]]
        try:
            magic, ver, flags, hdr_len, fi_off, fi_len = struct.unpack_from("<HBBIII", ext, 0)
            if magic == BTF_MAGIC:
                p = hdr_len + fi_off
                end = p + fi_len
                rec_size, = struct.unpack_from("<I", ext, p)
                p += 4
                while p < end:
                    sec_name_off, num = struct.unpack_from("<II", ext, p)
                    p += 8
                    secname = o.btf.str_at(sec_name_off)
                    shndx = byname.get(secname)
                    for k in range(num):
                        insn_off, type_id = struct.unpack_from("<II", ext, p + k * rec_size)
                        f = funcs.get((shndx, insn_off))
                        t = o.btf.types[type_id] if type_id < len(o.btf.types) else None
                        if f is not None and t is not None and t["kind"] == K_FUNC:
                            f.btf_id = type_id
                            f.linkage = t["vlen"]
                            f.linkage_pos = o.btf.base + t["info_off"]
                            proto = o.btf.types[t["size_type"]]
                            f.nargs = proto["vlen"] if proto["kind"] == K_FUNC_PROTO else -1
                            f.proto_ok, f.proto_why = global_proto_check(o.btf, type_id)
                            f.btf_name = t["name"]
                    p += num * rec_size
                o.ext_ok = True
        except struct.error:
            pass
    o.funclist = sorted(funcs.values(), key=lambda f: (f.shndx, f.off))
    o.by_name = {}
    for f in o.funclist:
        o.by_name.setdefault(f.name, f)
    # call graph
    text_like = [i for i, s in enumerate(secs) if (s["flags"] & 4) and s["type"] == 1]
    by_sec = {}
    for f in o.funclist:
        by_sec.setdefault(f.shndx, []).append(f)

    def func_at(shndx, off):
        for f in by_sec.get(shndx, ()):
            if f.off <= off < f.off + f.size:
                return f
        return None

    o.calls = []
    o.kfunc_calls = 0
    for si in text_like:
        s = secs[si]
        code = data[s["offset"]: s["offset"] + s["size"]]
        relm = rel.get(si, {})
        i = 0
        n = len(code) // 8
        while i < n:
            op = code[i * 8]
            regs = code[i * 8 + 1]
            src = regs >> 4
            imm, = struct.unpack_from("<i", code, i * 8 + 4)
            kind = None
            tsec = toff = None
            if op == 0x85 and src == 1:
                if i * 8 in relm:
                    sy = syms[relm[i * 8][0]]
                    if sy["shndx"] == 0:
                        kind = "kfunc"       # call against an undefined symbol: extern kfunc (libbpf makes it PSEUDO_KFUNC_CALL)
                        o.kfunc_calls = getattr(o, "kfunc_calls", 0) + 1
                    else:
                        kind, tsec, toff = "call", sy["shndx"], sy["value"] + (imm + 1) * 8
                else:
                    kind, tsec, toff = "call", si, (i + imm + 1) * 8
            elif op == 0x18:
                if src == 4:                 # already-resolved BPF_PSEUDO_FUNC (relative insn offset)
                    kind, tsec, toff = "ref", si, (i + imm + 1) * 8
                elif i * 8 in relm:
                    sy = syms[relm[i * 8][0]]
                    if 0 < sy["shndx"] < len(secs) and (secs[sy["shndx"]]["flags"] & 4):
                        # function address (callback): R_BPF_64_64 against a function or a code-section symbol; imm = byte offset
                        kind, tsec, toff = "ref", sy["shndx"], sy["value"] + (imm & 0xFFFFFFFF)
            if kind in ("call", "ref"):
                tgt = by_sec.get(tsec) and func_at(tsec, toff)
                caller = func_at(si, i * 8)
                o.calls.append(dict(kind=kind, caller=caller, target=tgt, sec=si, off=i * 8, tgt_off=(tsec, toff)))
            i += 2 if op == 0x18 else 1
    for c in o.calls:
        t, cf = c["target"], c["caller"]
        if t is None:
            continue
        if c["kind"] == "call":
            t.ncall += 1
        else:
            t.nref += 1
        if cf is not None:
            t.callers.append(cf.name)
            cf.callees.add(t.name)
    for f in o.funclist:
        f.is_entry = (f.sec != ".text")
    o.progs = [f.name for f in o.funclist if f.is_entry]
    return o


def effective_linkage(f):
    """linkage the verifier sees after libbpf: BTF linkage, except that a global ELF symbol with hidden/internal
    visibility is marked static by libbpf (mark_btf_static, libbpf >= 0.7)."""
    if f.linkage is None:
        return None
    if f.linkage == 1 and f.bind != 0 and (f.other & 3) in (1, 2):
        return 0
    return f.linkage


def reachable(o, entry_name):
    """set of subprogram names reachable from entry through calls and callback refs"""
    seen, stack = set(), [entry_name]
    while stack:
        n = stack.pop()
        f = o.by_name.get(n)
        if f is None:
            continue
        for c in f.callees:
            if c not in seen:
                seen.add(c)
                stack.append(c)
    return seen
