#!/usr/bin/env python3
"""show.py <cfg> <obj> <prog> [ctx] : verifier-log tail of the rejected build and
disassembly (with source) of the program in the rejected build and in ref."""
import subprocess, sys, os, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import parse_runs as P
from configs import OBJS  # noqa: E402

OBJDUMP = os.path.join(os.environ.get("EVAL_LLVM_BIN", "/usr/lib/llvm-21/bin"), "llvm-objdump")


def disasm(cfg, obj, prog, src=True):
    p = f"{OBJS}/{cfg}/{obj}"
    out = subprocess.run([OBJDUMP, "-dr", "--no-show-raw-insn"] + (["-S", "-l"] if src else []) + [p],
                         capture_output=True, text=True).stdout
    # cut out the function <prog>
    m = re.search(r"^[0-9a-f]+ <%s>:\n" % re.escape(prog), out, re.M)
    if not m:
        return "(function not found)"
    rest = out[m.end():]
    n = re.search(r"^[0-9a-f]+ <(?!LI\d|LBB|\.L)[^>]+>:\n", rest, re.M)
    return rest[: n.start()] if n else rest


if __name__ == "__main__":
    cfg, obj, prog = sys.argv[1:4]
    nlog = int(sys.argv[4]) if len(sys.argv) > 4 else 40
    run = P.load_run(cfg, "stock")
    v = run[(obj, prog)]
    print(f"### {cfg} {obj} {prog}: {v['verdict']} insns={v['insns']}")
    print("\n".join(v.get("log", [])[-nlog:]))


def around(cfg, obj, prog, idx, before=14, after=3, src=False):
    d = disasm(cfg, obj, prog, src=src)
    lines = d.splitlines()
    keep = []
    for i, l in enumerate(lines):
        m = re.match(r"\s+(\d+):\t", l)
        if m and idx - before <= int(m.group(1)) <= idx + after:
            keep.append(l)
        elif keep and not m and not l.strip().startswith(";"):
            keep.append(l)
    return "\n".join(keep)
