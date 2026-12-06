#!/usr/bin/env python3
# usage: python3 -I kfunc-diff.py [output-file] : source-level kfunc name diff between the 7.2.8 tree and the 6.12 / 6.6 trees.
# Same scan rules as mkart.py (BTF_ID_FLAGS(func, ...) outside Documentation/tools/samples/scripts and non-x86 arch).
# Output (default $EVAL_KART/kfunc-diff-vs-7.2.8.txt); the copy kept in kernels/results/ was produced on the 7.2.8 tree
# that the evaluation used: vanilla 7.2.8 plus ePass-only files, none of which registers a kfunc.
import os, re, sys

def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v

ksrc = env('EVAL_KSRC')
trees = {'7.2.8': f"{ksrc}/linux-{env('EVAL_KVER_7_2')}", '6.12': f"{ksrc}/linux-{env('EVAL_KVER_6_12')}", '6.6': f"{ksrc}/linux-{env('EVAL_KVER_6_6')}"}
out = sys.argv[1] if len(sys.argv) > 1 else f"{env('EVAL_KART')}/kfunc-diff-vs-7.2.8.txt"

def scan(src):
    rows = {}
    for root, dirs, files in os.walk(src):
        rel = os.path.relpath(root, src)
        if rel.startswith(('Documentation', 'tools', 'samples', 'scripts', '.git')) or (rel.startswith('arch') and not rel.startswith('arch/x86')):
            dirs[:] = []; continue
        for fn in files:
            if not fn.endswith(('.c', '.h')): continue
            p = os.path.join(root, fn)
            try: data = open(p, errors='replace').read()
            except OSError: continue
            if 'BTF_ID_FLAGS(func' not in data: continue
            for m in re.finditer(r'BTF_ID_FLAGS\(func,\s*(\w+)(?:,\s*([^)]*))?\)', data):
                rows[m.group(1)] = (m.group(2) or '').replace(' ', '') or '-', os.path.relpath(p, src)
    return rows

res = {k: scan(v) for k, v in trees.items()}
with open(out, 'w') as f:
    f.write('# kfunc registrations (BTF_ID_FLAGS(func,...)) by source scan; config-dependent (some are #ifdef-ed).\n')
    for v in ('6.12', '6.6'):
        a, b = set(res['7.2.8']), set(res[v])
        f.write(f'\n## in 7.2.8 but NOT in {v}: {len(a - b)} (a program using these will not load on {v})\n')
        for n in sorted(a - b): f.write(f'{n}\t{res["7.2.8"][n][0]}\t{res["7.2.8"][n][1]}\n')
        f.write(f'\n## in {v} but NOT in the 7.2.8 tree (renamed/removed): {len(b - a)}\n')
        for n in sorted(b - a): f.write(f'{n}\t{res[v][n][0]}\t{res[v][n][1]}\n')
        print(v, 'only-in-7.2.8', len(a - b), 'only-in-this', len(b - a), 'totals', len(a), len(b))
