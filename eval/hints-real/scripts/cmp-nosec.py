#!/usr/bin/env python3
"""cmp-nosec.py OUT.md NOSEC.txt...: per program, the stock libbpf (BASE) against the repository's libbpf (HP) on
objects without the hint section: verdict, errno, processed, xlated hash, jited size, loads, attribute hash."""
import re, sys, collections
def kv(s):
    return dict(re.findall(r'(\w+)=("[^"]*"|\S+)', s))
base, hp = {}, {}
for f in sys.argv[2:]:
    for line in open(f):
        w = line.rstrip('\n').split(' ', 2)
        if len(w) < 3:
            continue
        (base if w[0] == 'BASE' else hp)[w[1]] = kv(w[2])
keys = ('verdict', 'err', 'processed', 'xlated_hash', 'jited', 'loads', 'hinted', 'attr', 'insn_hash')
n = len(base)
same = collections.Counter()
diff = []
withsub = 0
for k, b in base.items():
    h = hp.get(k, {})
    for x in keys:
        same[x] += b.get(x) == h.get(x)
    if any(b.get(x) != h.get(x) for x in keys):
        diff.append(k)
ok = sum(1 for b in base.values() if b.get('verdict') == 'OK')
multi = sum(1 for b in hp.values() if int(b.get('funcs', 0)) > 1)
out = ['# Objects without the section: stock libbpf against the repository\'s libbpf (same kernel, same VM)', '',
       'programs: %d (%d load, %d fail with both; %d loaded with func_info for several functions); per field, programs with identical values:' % (n, ok, n - ok, multi), '',
       '| field | identical |', '|---|---|']
for x in keys:
    out.append('| %s | %d of %d |' % (x, same[x], n))
out += ['', 'programs with any difference: %d' % len(diff)] + ['* ' + d for d in diff[:50]]
open(sys.argv[1], 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
