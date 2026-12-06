#!/usr/bin/env python3
"""Count x86 instructions of the innermost loop (smallest backward-jump span) of a JITed program dump."""
import subprocess, re, sys
def insns(path):
    out = subprocess.run(['objdump','-D','-b','binary','-m','i386:x86-64','-M','intel','--no-show-raw-insn',path],capture_output=True,text=True).stdout
    res = []
    for l in out.splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\s+(.*)$', l)
        if m: res.append((int(m.group(1),16), m.group(2).strip()))
    return res
def innermost(path, keyoff='0x10'):
    ins = insns(path)
    addrs = {a:i for i,(a,_) in enumerate(ins)}
    best = None
    for i,(a,t) in enumerate(ins):
        m = re.match(r'^j\w+\s+0x([0-9a-f]+)', t)
        if m:
            tgt = int(m.group(1),16)
            if tgt < a and tgt in addrs:
                span = i - addrs[tgt] + 1
                body = ' '.join(t2 for _, t2 in ins[addrs[tgt]:i+1])
                if ('+' + keyoff + ']') not in body: continue
                if best is None or span < best[0]: best = (span, addrs[tgt], i)
    if not best: return None
    span, s, e = best
    return span, ins[s:e+1]
if __name__ == '__main__':
    d = sys.argv[1]; prog = sys.argv[2]; vs = sys.argv[3].split(',')
    show = len(sys.argv) > 4
    print(f'| {prog} | ' + ' | '.join(vs) + ' |')
    cells = []
    for v in vs:
        r = innermost(f'{d}/{v}.{prog}.jit.bin', '0x8' if 'ht_' in prog else '0x10')
        if r is None: cells.append('-'); continue
        cells.append(str(r[0]))
        if show:
            print(f'--- {v}: {r[0]} x86 insns'); [print('   ', t) for _,t in r[1]]
    print('| x86 insns in innermost loop | ' + ' | '.join(cells) + ' |')
