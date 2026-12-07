#!/usr/bin/env python3
"""guest side: python3 mgcount.py LIST OUT.jsonl [GOPT]  ; LIST lines: path<TAB>prog
For each program: stock (--raw) and merged default pipeline (--apply '') through epass-load: APPLY line (loaded, errno, processed, insns), FAIL line,
and the bytecode written with -o (the program the loader handed to the kernel) reduced to its may_goto instructions (code 0xe5, src_reg 0)."""
import json, subprocess, sys, os, struct
lst, out = sys.argv[1:3]
gopt = sys.argv[3:]   # e.g. -g isa=v3
def mg(path):
    try: b = open(path, 'rb').read()
    except FileNotFoundError: return None
    res = []; i = 0; n = len(b) // 8
    while i < n:
        code, rg, off, imm = struct.unpack_from('<BBhi', b, i * 8)
        if code == 0xe5 and (rg >> 4) == 0: res.append((i, off, imm))
        i += 2 if code == 0x18 else 1
    return {'n_insns': n, 'mg': res}
def run(args):
    for f in ('o.bin',):
        try: os.remove(f)
        except FileNotFoundError: pass
    p = subprocess.run(['nice', '-n', '10', './epass-load'] + args + ['-o', 'o.bin'], capture_output=True, text=True, errors='replace', timeout=600)
    d = {'rc': p.returncode, 'apply': next((l for l in p.stdout.splitlines() if l.startswith('APPLY')), ''), 'fail': next((l for l in p.stdout.splitlines() if l.startswith('FAIL')), ''),
         'runs': [l for l in p.stdout.splitlines() if l.startswith('RUN')], 'err': p.stderr.splitlines()[:3]}
    d.update(mg('o.bin') or {})
    return d
with open(out, 'w') as o:
    for line in open(lst):
        f = line.rstrip('\n').split('\t')
        if len(f) < 2: continue
        path, prog = f[:2]
        rec = {'path': path, 'prog': prog}
        try:
            rec['raw'] = run(['-p', prog, '--raw'] + gopt + [path])
            rec['pipe'] = run(['-p', prog, '--apply', ''] + gopt + [path])
        except subprocess.TimeoutExpired:
            rec['timeout'] = True
        o.write(json.dumps(rec) + '\n'); o.flush()
print('done')
