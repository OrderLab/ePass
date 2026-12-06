#!/usr/bin/env python3
"""What the two lowerings (xadd_dead, sdiv_lower) recover, per kernel.

usage: python3 -I tables-lowerings.py <results-dir>
"base" = subprograms + repair passes without the lowerings (<results-dir>/<k>/matrix.csv, base flow), "lowerings" = with them
(<results-dir>/lowerings/<k>/matrix.csv, lowerings flow); both made by classify.py. Reference set = programs accepted by Linux
6.12.118 with the -mcpu=v4 object. Writes <results-dir>/lowerings.md and <results-dir>/lowerings_regressions.csv.
"""
import csv, collections, os, re, sys
if len(sys.argv) < 2:
    sys.exit('usage: python3 -I tables-lowerings.py <results-dir>')
R = sys.argv[1]
KERNELS = [('u2004', 'Ubuntu 20.04 (5.4)', 3), ('d11', 'Debian 11 (5.10)', 3), ('u2204', 'Ubuntu 22.04 (5.15)', 3), ('d12', 'Debian 12 (6.1)', 3),
           ('u2404', 'Ubuntu 24.04 (6.8)', 4), ('d13', 'Debian 13 (6.12)', 4)]
def load(path):
    d = collections.defaultdict(dict)
    for r in csv.DictReader(open(path)): d[r['tag']][(r['obj'], r['prog'])] = r
    return d
gref = load(f'{R}/d13/matrix.csv')
ref = {x for x, r in gref['stock-v4'].items() if r['stage'] == 'ok'}
suite = lambda x: x[0].split('/')[0]
SETS = {'real tools (lbt+boot)': sorted(x for x in ref if suite(x) in ('lbt', 'boot')), 'kernel selftests': sorted(x for x in ref if suite(x) == 'st'),
        'micro-programs': sorted(x for x in ref if suite(x) == 'mod'), 'all': sorted(ref)}
base_run = {}; low_run = {}
for k, _, _ in KERNELS:
    if os.path.exists(f'{R}/{k}/matrix.csv') and os.path.exists(f'{R}/lowerings/{k}/matrix.csv'):
        base_run[k] = load(f'{R}/{k}/matrix.csv'); low_run[k] = load(f'{R}/lowerings/{k}/matrix.csv')
KS = [(k, l, L) for k, l, L in KERNELS if k in low_run]
ok = lambda d, t, x: d.get(t, {}).get(x, {}).get('stage') == 'ok'
out = []; P = out.append
norm = lambda s: re.sub(r'\d+', 'N', s)

P('# New lowerings: `xadd_dead` (fetch-add with dead result -> plain xadd) and `sdiv_lower` (sdiv/smod below ISA v4)\n')
P(f'Reference = Linux 6.12.118 ({len(ref)} programs). Kernel = the row. ePass lowers the v4 object to v3 (5.4-6.1) or v4 (6.8, 6.12). "base" = without the two lowerings (base flow), "with" = with them (lowerings flow).\n')
P('\n## T1. Accepted programs without / with each new pass\n')
for pn, xs in SETS.items():
    P(f'\n### {pn}: {len(xs)} reference programs (percent of the loadable denominator = reference minus class-(i) rejections of the v4 object)\n')
    P('| kernel | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass base (neither lowering) | + sdiv_lower only | + xadd_dead only | **+ both** | + both and best clang | **+ both vs best clang** |')
    P('|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|')
    for k, lab, L in KS:
        a, b = base_run[k], low_run[k]
        ci = sum(1 for x in xs if a['stock-v4'][x]['stage'] != 'ok' and a['stock-v4'][x]['cls'] == 'i'); den = len(xs) - ci
        f = lambda v: f'{v} ({100*v/den:.0f}%)'
        v4 = sum(ok(a, 'stock-v4', x) for x in xs); v1 = sum(ok(a, 'stock-v1', x) for x in xs)
        best = sum(any(ok(a, t, x) for t in ('stock-v4', 'stock-v3', 'stock-v2', 'stock-v1')) for x in xs)
        e4 = sum(ok(a, f'epass-v4-isa{L}', x) for x in xs)
        only_s = sum(ok(b, f'epass-v4-isa{L}-no_xadd_dead', x) for x in xs)
        only_x = sum(ok(b, f'epass-v4-isa{L}-no_sdiv_lower', x) for x in xs)
        both = sum(ok(b, f'epass-v4-isa{L}', x) for x in xs)
        both_best = sum(any(ok(a, t, x) for t in ('stock-v4', 'stock-v3', 'stock-v2', 'stock-v1')) or ok(b, f'epass-v4-isa{L}', x) for x in xs)
        cmpv = 'better' if both > best else 'equal' if both == best else 'worse'
        P(f'| {lab} | {den} | {f(v4)} | {f(v1)} | {f(best)} | {f(e4)} | {f(only_s)} | {f(only_x)} | **{f(both)}** | {f(both_best)} | {cmpv} ({both - best:+d}) |')

P('\n\n## T2. Programs flipped from rejected to accepted by each pass (reference set; "base" = the row with both lowerings off in the lowerings flow)\n')
P('| kernel | pop | flipped by xadd_dead | flipped by sdiv_lower | needs both | accepted with, rejected without (total) | **regressions** (accepted without the lowerings, rejected with them) |')
P('|---|---|---:|---:|---:|---:|---:|')
reg_rows = []
for k, lab, L in KS:
    b = low_run[k]; base = f'epass-v4-isa{L}-no_both'
    for pn, xs in SETS.items():
        fx = [x for x in xs if not ok(b, base, x) and ok(b, f'epass-v4-isa{L}-no_sdiv_lower', x)]
        fs = [x for x in xs if not ok(b, base, x) and ok(b, f'epass-v4-isa{L}-no_xadd_dead', x)]
        fb = [x for x in xs if not ok(b, base, x) and ok(b, f'epass-v4-isa{L}', x) and x not in fx and x not in fs]
        tot = [x for x in xs if not ok(b, base, x) and ok(b, f'epass-v4-isa{L}', x)]
        rg = [x for x in xs if ok(b, base, x) and not ok(b, f'epass-v4-isa{L}', x)]
        P(f'| {lab} | {pn} | {len(fx)} | {len(fs)} | {len(fb)} | {len(tot)} | {len(rg)} |')
        if pn == 'all':
            for x in rg:
                r = b[f'epass-v4-isa{L}'][x]; reg_rows.append([k, x[0], x[1], r['epass'], r['errline'][:100]])
P('\nControl: the row with both lowerings off in the lowerings flow must equal the base flow; mismatches (accepted in one, not the other), reference set:\n')
P('| kernel | mismatches |'); P('|---|---:|')
for k, lab, L in KS:
    mm = [x for x in ref if ok(base_run[k], f'epass-v4-isa{L}', x) != ok(low_run[k], f'epass-v4-isa{L}-no_both', x)]
    P(f'| {lab} | {len(mm)} {"(" + ", ".join(f"{a}:{b}" for a, b in mm[:3]) + ")" if mm else ""} |')

P('\n\n## T3. With both lowerings vs rebuilding (reference set; per program)\n')
for pn, xs in SETS.items():
    P(f'\n### {pn}: {len(xs)} programs\n')
    P('| kernel | both load | ePass only | best-rebuild only | neither | ePass only vs -mcpu=v1 | v1-rebuild only |')
    P('|---|---:|---:|---:|---:|---:|---:|')
    for k, lab, L in KS:
        a, b = base_run[k], low_run[k]; c = collections.Counter()
        for x in xs:
            e = ok(b, f'epass-v4-isa{L}', x); r = any(ok(a, t, x) for t in ('stock-v4', 'stock-v3', 'stock-v2', 'stock-v1'))
            c['both' if e and r else 'e' if e else 'r' if r else 'n'] += 1
            v1 = ok(a, 'stock-v1', x)
            c['e1'] += e and not v1; c['r1'] += v1 and not e
        P(f"| {lab} | {c['both']} | {c['e']} | {c['r']} | {c['n']} | {c['e1']} | {c['r1']} |")

P('\n\n## T4. Where the rebuild still loads and ePass with both lowerings does not (reference set, all populations)\n')
for k, lab, L in KS:
    a, b = base_run[k], low_run[k]
    rows = []
    for x in sorted(ref):
        okt = [t[6:] for t in ('stock-v1', 'stock-v2', 'stock-v3', 'stock-v4') if ok(a, t, x)]
        if okt and not ok(b, f'epass-v4-isa{L}', x):
            r = b[f'epass-v4-isa{L}'][x]
            rows.append((suite(x), x, r['epass'], norm(r['epass_detail'])[:50] if r['epass'] == 'fallback' else r['cls'] + ':' + r['sub'][:30], r['errline'][:70], ' '.join(okt)))
    P(f'\n**{lab}**: {len(rows)} programs')
    c = collections.Counter((s, e, d) for s, x, e, d, _, _ in rows)
    P('\n' + '; '.join(f'{n}x {s} {e}/{d}' for (s, e, d), n in c.most_common()))
    for s, x, e, d, el, okt in rows:
        if s in ('lbt', 'boot') or len(rows) <= 12:
            P(f'- {x[0]}:{x[1]} [{e}/{d}] {el} (loads at {okt})')

P('\n\n## T5. Reference-kernel check: ePass on the kernels that need no lowering (strict regressions: stock v4 object accepted, ePass output rejected; reference set)\n')
P('| kernel | accepted by v4 object | ePass base | ePass with both lowerings | strict regressions base | strict regressions with both |'); P('|---|---:|---:|---:|---:|---:|')
for k, lab, L in KS:
    a, b = base_run[k], low_run[k]
    P(f"| {lab} | {sum(ok(a,'stock-v4',x) for x in ref)} | {sum(ok(a,f'epass-v4-isa{L}',x) for x in ref)} | {sum(ok(b,f'epass-v4-isa{L}',x) for x in ref)} | "
      f"{sum(ok(a,'stock-v4',x) and not ok(a,f'epass-v4-isa{L}',x) for x in ref)} | {sum(ok(b,'stock-v4',x) and not ok(b,f'epass-v4-isa{L}',x) for x in ref)} |")

open(f'{R}/lowerings.md', 'w').write('\n'.join(out) + '\n')
with open(f'{R}/lowerings_regressions.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['kernel', 'obj', 'prog', 'epass', 'errline']); w.writerows(reg_rows)
print('\n'.join(out))
