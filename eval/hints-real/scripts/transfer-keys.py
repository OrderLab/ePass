#!/usr/bin/env python3
"""transfer-keys.py SRCDIR TARGETDIR OUT.md: for the records of each source build (SRCDIR/X.txt, text form of its
section) and every other build (TARGETDIR/Y.o), how many records the current key (function + offset, checked
opcode/registers) places, and how many a context key would place: the record's instruction window (4 before,
8 from the record, opcode and registers) found exactly once in the same function of the target. No kernel."""
import collections, glob, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import elfmini

src, tdir, outp = sys.argv[1], sys.argv[2], sys.argv[3]
targets = {os.path.basename(p)[:-2]: elfmini.functions(p) for p in sorted(glob.glob(tdir + '/*.o'))}
W0, W1 = 4, 8


def win(ins, k):
    if k - W0 < 0 or k + W1 > len(ins):
        return None
    return tuple((c, d, s) for (c, d, s, o, i) in ins[k - W0:k + W1])


tot = collections.Counter()
rows = []
for sp in sorted(glob.glob(src + '/*.txt')):
    x = os.path.basename(sp)[:-4]
    recs = [l.rstrip('\n').split('\t') for l in open(sp) if l.strip() and not l.startswith('#')]
    xf = targets[x]
    for y, yf in targets.items():
        if y == x:
            continue
        c = collections.Counter()
        for r in recs:
            func, off = r[1], int(r[2])
            code, dst, srcr = r[9].split('/')
            code, dst, srcr = int(code, 16), int(dst), int(srcr)
            c['records'] += 1
            f = yf.get(func)
            if f is None:
                c['no_function'] += 1
                continue
            if off < len(f) and (f[off][0], f[off][1]) == (code, dst) and (f[off][2] == srcr or code == 0x18):
                c['offset_key'] += 1
            w = win(xf.get(func, []), off)
            if w is None:
                continue
            hits = [q for q in range(len(f)) if win(f, q) == w]
            if len(hits) == 1:
                c['context_key'] += 1
                c['context_same_offset'] += hits[0] == off
            elif len(hits) > 1:
                c['context_ambiguous'] += 1
        rows.append((x, y, c))
        tot.update(c)
out = ['# Record keys across builds of tracexec (static analysis of the objects, no load)', '',
       'Records of %d source builds put into the %d other builds: %d record placements.' % (len(glob.glob(src + '/*.txt')), len(targets) - 1, tot['records']), '',
       '| key | records placed | share |', '|---|---|---|']
for k in ('offset_key', 'context_key', 'context_same_offset', 'context_ambiguous', 'no_function'):
    out.append('| %s | %d | %.1f %% |' % (k, tot[k], 100.0 * tot[k] / max(1, tot['records'])))
same_flavour = collections.Counter()
for x, y, c in rows:
    kind = ('same commit, ' if x.split('_')[0] == y.split('_')[0] else 'other commit, ') + ('same flavour' if x.split('_')[-1] == y.split('_')[-1] else 'other flavour')
    same_flavour[(kind, 'records')] += c['records']
    same_flavour[(kind, 'offset_key')] += c['offset_key']
    same_flavour[(kind, 'context_key')] += c['context_key']
out += ['', '| source and target | records | offset key places | context key places |', '|---|---|---|---|']
for kind in sorted({k for k, _ in same_flavour}):
    out.append('| %s | %d | %d | %d |' % (kind, same_flavour[(kind, 'records')], same_flavour[(kind, 'offset_key')], same_flavour[(kind, 'context_key')]))
open(outp, 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
