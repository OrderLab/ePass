#!/usr/bin/env python3
"""Compare BPF_PROG_TEST_RUN outputs of port_run.v4.o across kernels: reference = Linux 6.12.118 stock (native sdiv/smod, fetching atomics).
usage: python3 -I trun-compare.py <results-dir>     reads <results-dir>/trun/<kernel>.<prog>.<mode>.txt (run-trun.sh), writes <results-dir>/trun.md"""
import os, re, sys
if len(sys.argv) < 2:
    sys.exit('usage: python3 -I trun-compare.py <results-dir>')
RES = sys.argv[1]
R = RES + '/trun'
K = [('u2004', '5.4'), ('d11', '5.10'), ('u2204', '5.15'), ('d12', '6.1'), ('u2404', '6.8'), ('d13', '6.12')]
def rd(k, prog, mode):
    p = f'{R}/{k}.{prog}.{mode}.txt'
    if not os.path.exists(p): return None, []
    t = open(p, errors='replace').read()
    rows = [l.strip() for l in t.splitlines() if l.startswith('ret=')]
    loaded = 'LOADED' in t
    insn = re.search(r'LOADED insns=(\d+)', t)
    err = '' if loaded else (re.search(r'(invalid[^\n]*|BPF_[A-Z]+ uses[^\n]*|unknown opcode[^\n]*|[^\n]*uses reserved[^\n]*)', t) or [''])[0][:70]
    return (int(insn.group(1)) if insn else None, err), rows
out = ['# Kernel-level check (BPF_PROG_TEST_RUN) of xadd_dead / sdiv_lower\n',
       'Program: `corpus/trun/port_run.bpf.c` built with clang-21 -mcpu=v4; `sd` = 10 signed div/mod forms on (a,b) from the packet, `xa` = dead-result atomic fetch-adds on .bss counters.',
       'Reference outputs: Debian 13 (6.12.118) loading the v4 object as is (native sdiv/smod, atomic fetch). "stock" = same object, ePass off; "ePass v3/v1" = ePass with both lowerings, targeting isa=v3 / isa=v1.\n',
       '| program | kernel | mode | loaded | insns | cases | outputs equal to 6.12 native | error when not loaded |', '|---|---|---|---|---:|---:|---:|---|']
for prog, n in (('sd', 1029), ('xa', 30)):
    _, ref = rd('d13', prog, 'stock')
    for k, kv in K:
        for mode in ('stock', 'epass_v3', 'epass_v1'):
            info, rows = rd(k, prog, mode)
            if info is None: continue
            insn, err = info
            eq = sum(1 for a, b in zip(ref, rows) if a == b) if rows else 0
            out.append(f'| {prog} | {kv} | {mode} | {"yes" if rows else "no"} | {insn or ""} | {len(rows)} (ref {len(ref)}) | {eq} | {err} |')
open(f'{RES}/trun.md', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
