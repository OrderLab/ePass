#!/usr/bin/env python3
"""Instruction indexes of one BPF function, relative to the function start (what
libbpf passes to the kernel for that program), parsed from llvm-objdump -d.
  insn.py FILE.dis FUNC             print every insn with its relative index
  insn.py FILE.dis FUNC REGEX       print only matching insns
"""
import re, sys

def parse(path, func):
    cur = None; first = None; out = []
    for l in open(path):
        m = re.match(r'^[0-9a-f]+ <([^>]+)>:', l)
        if m:
            name = m.group(1)
            if not (name.startswith('LBB') or re.match(r'^l0_\d+$', name)):
                cur = name
            continue
        m = re.match(r'^\s*(\d+):\t(.*)$', l)
        if m and cur == func:
            a = int(m.group(1))
            if first is None:
                first = a
            out.append((a - first, m.group(2)))
    return out

if __name__ == '__main__':
    rows = parse(sys.argv[1], sys.argv[2])
    pat = re.compile(sys.argv[3]) if len(sys.argv) > 3 else None
    for i, t in rows:
        if pat is None or pat.search(t):
            print(i, t)
