"""Compiler configurations of the matrix and the paths shared by every script of this directory.

Every configuration compiles the identical source with identical corpus
flags; only the compiler, -O level and -mcpu change. clang-17 has no
-mcpu=v4, so it uses v3 (its highest level).

Paths come from eval/env.sh (source it first). One run of the matrix is selected with
MATRIX_RUN (default 6.12; 6.6 is the second kernel; 7.2 is the comparison run):
    WORK     $EVAL_RAW/matrix/<run>           raw/ results/ logs/ of the run (large, not committed)
    OBJS     $EVAL_OBJS                       compiled objects <cfg>/<id>.bpf.o  (6.12)
             $EVAL_OBJS/kernel-<run>          (other runs)
    INC      $WORK/include                    vmlinux.h + libbpf headers of the run's kernel (make-includes.sh)
"""
import os
import subprocess
import sys


def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


RUN = os.environ.get("MATRIX_RUN", "6.12")
if RUN not in ("6.12", "6.6", "7.2"):
    sys.exit(f"MATRIX_RUN must be 6.12, 6.6 or 7.2, not {RUN!r}")
KVER = env("EVAL_KVER_" + RUN.replace(".", "_"))          # e.g. 6.12.120
KTREE = f"{env('EVAL_KSRC')}/linux-{KVER}"                # unpacked kernel source: selftests, tools/include
KHDR = f"{env('EVAL_KHDR')}/{RUN}/include"                # make headers_install output of that kernel
KART = f"{env('EVAL_KART')}/{RUN}"                        # vmlinux.h, bpf/*.h of that kernel
WORK = f"{env('EVAL_RAW')}/matrix/{RUN}"
OBJS = env("EVAL_OBJS") if RUN == "6.12" else f"{env('EVAL_OBJS')}/kernel-{RUN}"
INC = f"{WORK}/include"
INC_CONST = f"{WORK}/include_const"                        # 6.6 only, see c21-O0h
TP = env("EVAL_THIRD_PARTY")                              # bcc, libbpf-bootstrap, scx, xdp-tools, xdp-tutorial
EPASS = env("EPASS_REPO")                                 # the repository's own test programs
D = WORK                                                   # root of raw/ results/ logs/ (kept as the name used by the scripts)

# name: (family, compiler, optlevel, mcpu)
CONFIGS = {
    "ref":      ("clang", "clang-21", "-O2", "v4"),
    "c21-O0":   ("clang", "clang-21", "-O0", "v4"),
    "c21-O1":   ("clang", "clang-21", "-O1", "v4"),
    "c21-O3":   ("clang", "clang-21", "-O3", "v4"),
    "c21-Os":   ("clang", "clang-21", "-Os", "v4"),
    "c21-Oz":   ("clang", "clang-21", "-Oz", "v4"),
    "c21-v1":   ("clang", "clang-21", "-O2", "v1"),
    "c21-v2":   ("clang", "clang-21", "-O2", "v2"),
    "c21-v3":   ("clang", "clang-21", "-O2", "v3"),
    "c17-O2":   ("clang", "clang-17", "-O2", "v3"),
    "c18-O2":   ("clang", "clang-18", "-O2", "v4"),
    "c19-O2":   ("clang", "clang-19", "-O2", "v4"),
    "c20-O2":   ("clang", "clang-20", "-O2", "v4"),
    "gcc-O2":   ("gcc", "bpf-gcc", "-O2", "v4"),
    "gcc-O1":   ("gcc", "bpf-gcc", "-O1", "v4"),
    "gcc-Os":   ("gcc", "bpf-gcc", "-Os", "v4"),
}

MAIN_ORDER = ["ref", "c21-O0", "c21-O1", "c21-Os", "gcc-O2", "c21-O3", "c21-Oz",
              "c21-v3", "c21-v2", "c21-v1", "c20-O2", "c19-O2", "c18-O2", "c17-O2",
              "gcc-O1", "gcc-Os"]

if RUN == "6.6":
    # sensitivity run (6.6 only): -O0 with the `const` helper-pointer declarations of libbpf >= 1.4.
    # The 6.6 tree's libbpf headers declare helper pointers without `const`, so clang -O0 emits
    # `callx` for every helper call (cluster K25); c21-O0h is the comparable -O0 row.
    CONFIGS["c21-O0h"] = ("clang", "clang-21", "-O0", "v4")
    MAIN_ORDER.insert(MAIN_ORDER.index("c21-O0") + 1, "c21-O0h")

# compiler name used in CONFIGS -> executable (all set in env.sh)
COMPILER = {
    "clang-21": env("EVAL_CLANG"),
    "clang-20": env("EVAL_CLANG20"),
    "clang-19": env("EVAL_CLANG19"),
    "clang-18": env("EVAL_CLANG18"),
    "clang-17": env("EVAL_CLANG17"),
    "bpf-gcc": env("EVAL_BPF_GCC"),
}

_sysinc_cache = {}


def sys_includes(host_cc):
    """-idirafter for the host compiler's default include dirs (as the
    selftests Makefile's get_sys_includes does)."""
    if host_cc in _sysinc_cache:
        return _sysinc_cache[host_cc]
    out = subprocess.run([host_cc, "-v", "-E", "-"], input="", capture_output=True, text=True).stderr
    dirs, on = [], False
    for line in out.splitlines():
        if line.startswith("#include <...> search starts here:"):
            on = True
            continue
        if line.startswith("End of search list."):
            break
        if on:
            dirs += ["-idirafter", line.strip()]
    _sysinc_cache[host_cc] = dirs
    return dirs


def compile_cmd(cfg, src, out, cflags):
    fam, cc, opt, mcpu = CONFIGS[cfg]
    exe = COMPILER[cc]
    if fam == "clang":
        pre = [f"-I{INC_CONST}"] if cfg == "c21-O0h" else []
        return ([exe, "-g", opt, "--target=bpfel", "-mcpu=" + mcpu, "-Wno-unknown-warning-option"] + pre
                + cflags + sys_includes(exe) + ["-c", src, "-o", out])
    # GCC flags follow the selftests' GCC_BPF_BUILD_RULE
    # gcc 16 defaults to C23 where true/false are keywords (vmlinux.h has `false = 0` enumerators):
    # force gnu11 as the selftests do
    return ([exe, "-g", opt, "-mcpu=" + mcpu, "-DBPF_NO_PRESERVE_ACCESS_INDEX", "-Wno-attributes"]
            + [f for f in cflags if f not in GCC_DROP and not f.startswith("-std=")] + ["-std=gnu11"]
            + sys_includes(env("EVAL_HOST_CC")) + ["-c", src, "-o", out])


# clang-only flags that bpf-gcc rejects
GCC_DROP = {"-Wno-unknown-warning-option", "-Wno-microsoft-anon-tag",
            "-Wno-compare-distinct-pointer-types", "-Wno-initializer-overrides",
            "-mlittle-endian"}
