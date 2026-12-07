#!/usr/bin/env python3
"""Compare per-program verifier results of two runs (stock vs hints kernel, no hints):
verdict, err, insns processed, total/peak states must match exactly."""
import re, sys
def load(p):
    d = {}; obj = None; dup = {}
    for l in open(p, errors='replace'):
        m = re.match(r'^(?:# )?OBJ (\S+)', l)
        if m: obj = m.group(1); continue
        if l.startswith('RESULT'):
            f = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', l))
            k = (obj, f['prog'])
            if k in d: dup[k] = dup.get(k, 1) + 1
            d[k] = (f['verdict'], f['err'], f['insns'], f['total_states'], f['peak_states'], f.get('msg', ''))
    return d
a, b = load(sys.argv[1]), load(sys.argv[2])
common = sorted(set(a) & set(b))
diff = [k for k in common if a[k] != b[k]]
print(f'programs: stock {len(a)}, hints-kernel {len(b)}, common {len(common)}, only-stock {len(set(a)-set(b))}, only-hints {len(set(b)-set(a))}')
ok = sum(1 for k in common if a[k][0] == 'OK')
print(f'accepted on both: {sum(1 for k in common if a[k][0]=="OK" and b[k][0]=="OK")}, rejected on both: {sum(1 for k in common if a[k][0]!="OK" and b[k][0]!="OK")}')
print(f'identical (verdict, err, insns, total_states, peak_states): {len(common)-len(diff)}; different: {len(diff)}')
for k in diff[:40]:
    print('DIFF', k, a[k], b[k])
for k in sorted(set(a) - set(b))[:10]: print('ONLY-STOCK', k)
for k in sorted(set(b) - set(a))[:10]: print('ONLY-HINTS', k)
