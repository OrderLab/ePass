"""Compiler configurations of the compiler matrix.

Every configuration compiles the identical source with identical corpus
flags; only the compiler, -O level and -mcpu change. clang-17 has no
-mcpu=v4, so it uses v3 (its highest level).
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

import subprocess

D = MATRIX_DIR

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
    if fam == "clang":
        return ([cc, "-g", opt, "--target=bpfel", "-mcpu=" + mcpu, "-Wno-unknown-warning-option"]
                + cflags + sys_includes(cc) + ["-c", src, "-o", out])
    # GCC flags follow the selftests' GCC_BPF_BUILD_RULE
    # gcc 16 defaults to C23 where true/false are keywords (vmlinux.h has `false = 0` enumerators):
    # force gnu11 as the selftests do
    return ([cc, "-g", opt, "-mcpu=" + mcpu, "-DBPF_NO_PRESERVE_ACCESS_INDEX", "-Wno-attributes"]
            + [f for f in cflags if f not in GCC_DROP and not f.startswith("-std=")] + ["-std=gnu11"]
            + sys_includes("gcc") + ["-c", src, "-o", out])


# clang-only flags that bpf-gcc rejects
GCC_DROP = {"-Wno-unknown-warning-option", "-Wno-microsoft-anon-tag",
            "-Wno-compare-distinct-pointer-types", "-Wno-initializer-overrides",
            "-mlittle-endian"}
