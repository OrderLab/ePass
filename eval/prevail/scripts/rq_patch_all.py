#!/usr/bin/env python3
"""Patch the comm-filter loop of the 4 bcc runqslower programs (and bitesize): retarget the loop-entry goto to the exit test (test at the head) and change
the test from == 16 to >= 16.  Prints the objdump lines that change.  usage: rq_patch_all.py <in.o> <out.o> prog..."""
import os, subprocess, re, sys, shutil
PATCH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'patch_insn.py')
src, dst = sys.argv[1:3]; progs = sys.argv[3:]
shutil.copy(src, dst)
for p in progs:
    dis = subprocess.run(['llvm-objdump', '-d', '--no-show-raw-insn', src], capture_output=True, text=True).stdout
    m = re.search(r'<%s>:\n(.*?)(?:\n\n|\Z)' % re.escape(p), dis, re.S)
    ins = {}
    for l in m.group(1).splitlines():
        mm = re.match(r'\s*(\d+):\s+(.*)', l)
        if mm: ins[int(mm.group(1))] = mm.group(2)
    t = [i for i, s in ins.items() if re.match(r'if r\d+ == 0x10 goto', s)]
    assert len(t) == 1, (p, t)
    t = t[0]
    g = [i for i, s in ins.items() if s.startswith('goto +') and i + 1 + int(re.search(r'goto \+(0x[0-9a-f]+)', s).group(1), 16) == t + 1]
    assert len(g) == 1, (p, g)
    g = g[0]
    print(p, 'test slot', t, ':', ins[t], '| entry goto slot', g, ':', ins[g])
    subprocess.run(['python3', '-I', PATCH, dst, dst, p, str(g), '--off', str(t - g - 1)], check=True, capture_output=True)
    subprocess.run(['python3', '-I', PATCH, dst, dst, p, str(t), '--opcode', '0x35'], check=True, capture_output=True)
