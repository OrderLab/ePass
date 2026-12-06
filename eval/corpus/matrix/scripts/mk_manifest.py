#!/usr/bin/env python3
"""Generate the sources manifest: one row per BPF source file.

usage: python3 -I mk_manifest.py [--out FILE]      (default: $WORK/results/manifest.csv, see configs.py)

Columns: id, corpus, src, sha256, cflags, license.
Corpus flags are fixed per corpus and identical across compiler configurations.
Paths are written with placeholders so that the file is the same on every machine:
    @KTREE@  unpacked kernel source of the run      @KHDR@  its make headers_install output
    @INC@    vmlinux.h + libbpf headers (make-includes.sh)
    @TP@     $EVAL_THIRD_PARTY (bcc, libbpf-bootstrap, scx, xdp-tools, xdp-tutorial)
    @EPASS@  the repository checkout ($EPASS_REPO): its own test programs
build.py expands them. The sha256 is that of the source file; verify_sources.py compares it with
the files found on this machine.
"""
import argparse, csv, glob, hashlib, os, sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import KTREE, KHDR, INC, TP, EPASS, WORK  # noqa: E402

PH = [(KTREE, "@KTREE@"), (KHDR, "@KHDR@"), (INC, "@INC@"), (TP, "@TP@"), (EPASS, "@EPASS@")]
ST = f"{KTREE}/tools/testing/selftests/bpf"
ARCH = "-D__TARGET_ARCH_x86"

rows = []


def portable(s):
    """replace machine paths by placeholders (longest prefix first)"""
    for real, ph in sorted(PH, key=lambda x: -len(x[0])):
        s = s.replace(real, ph)
    return s


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def add(corpus, src, cflags, license, name=None):
    stem = name or os.path.basename(src)
    for suf in (".bpf.c", ".c"):
        if stem.endswith(suf):
            stem = stem[: -len(suf)]
            break
    rows.append(dict(id=f"{corpus}__{stem}", corpus=corpus, src=portable(src), sha256=sha256(src),
                     cflags=portable(" ".join(cflags)), license=license))


# 1. kernel selftests (flags of the selftests Makefile's BPF_CFLAGS, minus -Werror)
st_flags = ["-Wall", ARCH, "-mlittle-endian", f"-I{INC}", f"-I{ST}", f"-I{KTREE}/tools/include/uapi",
            f"-I{KTREE}/tools/include", f"-I{KHDR}", "-std=gnu11",
            "-fno-strict-aliasing", "-Wno-microsoft-anon-tag", "-fms-extensions",
            "-Wno-compare-distinct-pointer-types", "-Wno-initializer-overrides",
            "-DENABLE_ATOMICS_TESTS"]
for f in sorted(glob.glob(f"{ST}/progs/*.c")):
    b = os.path.basename(f)
    if b.startswith("btf__"):   # BTF fixtures, no programs (SKEL_BLACKLIST)
        continue
    add("st", f, st_flags, "GPL-2.0 (Linux selftests)")

# 2. the repository's own test programs (core-rs/bpftests, test/progs)
ep_flags = ["-Wall", ARCH, f"-I{INC}", f"-I{KHDR}", "-I/usr/include/x86_64-linux-gnu"]
for f in sorted(glob.glob(f"{EPASS}/core-rs/bpftests/*.c")):
    add("epbt", f, ep_flags, "repository test program (GPL-2.0, see the repository)")
for f in sorted(glob.glob(f"{EPASS}/test/progs/**/*.c", recursive=True)):
    rel = os.path.relpath(f, f"{EPASS}/test/progs").replace("/", "_")
    add("eptp", f, ep_flags, "repository test program of mixed origin (see the file headers)", name=rel)

# 3. bcc libbpf-tools (their pinned x86 vmlinux.h, our libbpf headers)
LT = f"{TP}/bcc/libbpf-tools"
if os.path.isdir(LT):
    lt_flags = ["-Wall", ARCH, f"-I{LT}/x86", f"-I{LT}", f"-I{INC}/bpfonly", f"-I{KTREE}/tools/include/uapi"]
    for f in sorted(glob.glob(f"{LT}/*.bpf.c")):
        add("bcc", f, lt_flags, "GPL-2.0 OR BSD (bcc libbpf-tools)")

# 4. libbpf-bootstrap examples
BS = f"{TP}/libbpf-bootstrap/examples/c"
if os.path.isdir(BS):
    bs_flags = ["-Wall", ARCH, f"-I{INC}", f"-I{KTREE}/tools/include/uapi"]
    for f in sorted(glob.glob(f"{BS}/*.bpf.c")):
        add("lbb", f, bs_flags, "BSD-3-Clause OR GPL-2.0 (libbpf-bootstrap)")

# 5. xdp-tutorial
XT = f"{TP}/xdp-tutorial"
if os.path.isdir(XT):
    xt_flags = ["-Wall", f"-I{XT}/common", f"-I{XT}/headers", f"-I{TP}/xdp-tools/headers",
                f"-I{INC}/bpfonly", f"-I{KHDR}", "-I/usr/include/x86_64-linux-gnu"]
    for f in sorted(glob.glob(f"{XT}/*/*kern*.c")):
        rel = os.path.relpath(f, XT).replace("/", "_")
        add("xdptut", f, xt_flags, "GPL-2.0 (xdp-tutorial)", name=rel)

# 6. xdp-tools
XS = f"{TP}/xdp-tools"
if os.path.isdir(XS):
    # lib/defines.mk BPF_CFLAGS (minus -Werror) and DEFINES; lib/util/*.bpf.c
    # are configure-time feature probes and are skipped
    xs_flags = ["-Wall", "-Wno-unused-value", "-Wno-pointer-sign", "-Wno-compare-distinct-pointer-types",
                "-Wno-visibility", "-fno-stack-protector", "-std=gnu2x", "-D__BPF_TRACING__",
                "-DBPF_DIR_MNT=\"/sys/fs/bpf\"", "-DBPF_OBJECT_PATH=\"/usr/local/lib/bpf\"",
                "-DMAX_DISPATCHER_ACTIONS=10", "-DDEBUG", "-DHAVE_LIBBPF_BPF_PROGRAM__TYPE",
                "-DHAVE_LIBBPF_BPF_PROGRAM__FLAGS",
                f"-I{XS}/headers", f"-I{INC}/bpfonly", f"-I{KHDR}", "-I/usr/include/x86_64-linux-gnu"]
    for f in sorted(glob.glob(f"{XS}/*/*.bpf.c") + glob.glob(f"{XS}/lib/*/*.bpf.c")):
        if "/lib/util/" in f and not f.endswith("xdpsock.bpf.c"):
            continue
        rel = os.path.relpath(f, XS).replace("/", "_")
        add("xdptools", f, xs_flags, "GPL-2.0 (xdp-tools)", name=rel)

# 7. sched_ext schedulers
SC = f"{TP}/scx/scheds"
if os.path.isdir(SC):
    sc_flags = ["-Wall", ARCH, f"-I{SC}/include", f"-I{SC}/include/arch/x86", f"-I{SC}/include/bpf-compat",
                f"-I{SC}/include/lib", f"-I{SC}/vmlinux", f"-I{SC}/vmlinux/arch/x86", f"-I{TP}/scx/lib/include",
                f"-I{INC}/bpfonly", "-fno-stack-protector", "-std=gnu11"]
    for f in sorted(glob.glob(f"{SC}/rust/*/src/bpf/*.bpf.c") + glob.glob(f"{SC}/c/*.bpf.c")
                    + glob.glob(f"{SC}/experimental/*/src/bpf/*.bpf.c")):
        parts = os.path.relpath(f, SC).split("/")
        add("scx", f, sc_flags + [f"-I{os.path.dirname(f)}"], "GPL-2.0 (sched_ext/scx)",
            name=parts[1] + "_" + parts[-1])

ap = argparse.ArgumentParser()
ap.add_argument("--out", default=f"{WORK}/results/manifest.csv")
a = ap.parse_args()
os.makedirs(os.path.dirname(a.out), exist_ok=True)
with open(a.out, "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["id", "corpus", "src", "sha256", "cflags", "license"])
    w.writeheader()
    ids = set()
    for r in rows:
        assert r["id"] not in ids, r["id"]
        ids.add(r["id"])
        w.writerow(r)
print(Counter(r["corpus"] for r in rows))
