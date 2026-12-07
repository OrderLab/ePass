#!/usr/bin/env python3
"""The headline table (headline.md): reference = programs accepted by Linux 6.12.118 (Debian 13) with the -mcpu=v4 object.

usage: python3 -I headline.py <results-dir>     (results-dir = $PORT_RES, default $EVAL_RAW/portability; classify.py has made
       <results-dir>/<kernel>/matrix.csv for the base flow and <results-dir>/lowerings/<kernel>/matrix.csv for the lowerings flow)
Optional: PORT_EARLIER_RES = a directory with <kernel>/matrix.csv of an earlier ePass core (without bpf-to-bpf call support); without it
that column is n/a (the recorded headline.md has it, measured once, not reproducible with the current tool).

Columns: v4 object | clang v1 | best clang -mcpu | ePass, earlier core | ePass, subprograms + repair passes (the base flow) |
ePass, with both lowerings (xadd_dead, sdiv_lower; the lowerings flow), as number of programs and percent of the loadable denominator
(reference minus class-(i) rejections of the v4 object on that kernel).
"""
import csv, collections, os, sys
if len(sys.argv) < 2:
    sys.exit('usage: python3 -I headline.py <results-dir>')
R = sys.argv[1]; EARLIER = os.environ.get('PORT_EARLIER_RES', '')
KERNELS = [('u2004', 'Ubuntu 20.04', '5.4.0-216', 3), ('d11', 'Debian 11', '5.10.0-46', 3), ('u2204', 'Ubuntu 22.04', '5.15.0-203', 3), ('d12', 'Debian 12', '6.1.0-57', 3),
           ('u2404', 'Ubuntu 24.04', '6.8.0-147', 4), ('g66', 'vanilla 6.6.163', '6.6.163', 4), ('d13', 'Debian 13 (REFERENCE)', '6.12.118', 4)]
def load(path):
    d = collections.defaultdict(dict)
    for r in csv.DictReader(open(path)): d[r['tag']][(r['obj'], r['prog'])] = r
    return d
ref = {x for x, r in load(f'{R}/d13/matrix.csv')['stock-v4'].items() if r['stage'] == 'ok'}
suite = lambda x: x[0].split('/')[0]
_g = load(f'{R}/u2004/matrix.csv')
V4F = ('ldsx', 'movsx', 'sdiv', 'bswap', 'gotol')
# programs whose -mcpu=v1 object still contains a v4 instruction (hand-written inline asm): no rebuild can remove it
ASM4 = {x for x in ref if x in _g['stock-v1'] and any(t.split('=')[0] in V4F for t in _g['stock-v1'][x]['feat_orig'].split())}
POPS = [('real tools (bcc libbpf-tools + libbpf-bootstrap)', lambda x: suite(x) in ('lbt', 'boot')),
        ('kernel selftests', lambda x: suite(x) == 'st'),
        ('compiled-C programs: real tools + micro + selftests that are not inline-asm v4 tests', lambda x: x not in ASM4),
        ('selftests written as inline asm with v4 instructions (a rebuild at a lower -mcpu cannot remove the instruction)', lambda x: x in ASM4),
        ('all populations', lambda x: True)]
ok = lambda d, t, x: d.get(t, {}).get(x, {}).get('stage') == 'ok'
out = ['# Headline: portability to older kernels, reference = Linux 6.12.118 (programs accepted by Debian 13 with the clang-21 -mcpu=v4 object)\n',
       f'{len(ref)} reference programs (real tools {sum(1 for x in ref if suite(x) in ("lbt","boot"))}, selftests {sum(1 for x in ref if suite(x)=="st")}, micro {sum(1 for x in ref if suite(x)=="mod")}). '
       'Every cell is a verdict of the kernel in the row (guest booted from the distribution image; the vanilla row is a stock 6.6.163 build). '
       'Percent = of the loadable denominator (reference programs minus those that kernel rejects for a non-verifier reason such as a missing kfunc/helper/attach target with the v4 object).\n',
       '* "ePass, earlier core" = the first ePass core (no bpf-to-bpf calls); "ePass, subprograms" = subprograms, callbacks, may_goto and the eight repair passes;'
       ' "ePass, + lowerings" = that plus `xadd_dead` + `sdiv_lower`. ePass lowers the v4 object to the kernel level (v3 for 5.4-6.1, v4 from 6.6).',
       '* best clang = per-program best of clang -mcpu v1..v4 (an oracle that needs the source and a rebuild).\n']
for pn, sel in POPS:
    xs = sorted(x for x in ref if sel(x))
    out.append(f'\n## {pn}: {len(xs)} reference programs\n')
    out.append('| kernel | uname | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass, earlier core | ePass, subprograms | **ePass, + lowerings** | + lowerings minus best clang |')
    out.append('|---|---|---:|---:|---:|---:|---:|---:|---:|---:|')
    for k, lab, un, L in KERNELS:
        p_sub = f'{R}/{k}/matrix.csv' if k != 'g66' else None
        p_low = f'{R}/lowerings/{k}/matrix.csv'
        if not os.path.exists(p_low): continue
        low_run = load(p_low)
        sub_run = load(p_sub) if p_sub and os.path.exists(p_sub) else None
        old = load(f'{EARLIER}/{k}/matrix.csv') if EARLIER and os.path.exists(f'{EARLIER}/{k}/matrix.csv') else None
        base = sub_run if sub_run else low_run                     # source of the stock rows
        ci = sum(1 for x in xs if base['stock-v4'][x]['stage'] != 'ok' and base['stock-v4'][x]['cls'] == 'i'); den = len(xs) - ci
        f = lambda v: f'{v} ({100*v/den:.0f}%)' if den else '-'
        v4 = sum(ok(base, 'stock-v4', x) for x in xs); v1 = sum(ok(base, 'stock-v1', x) for x in xs)
        best = sum(any(ok(base, t, x) for t in ('stock-v4', 'stock-v3', 'stock-v2', 'stock-v1')) for x in xs)
        eg = f(sum(ok(old, f'epass-v4-isa{L}', x) for x in xs)) if old else 'n/a'
        e4 = f(sum(ok(sub_run, f'epass-v4-isa{L}', x) for x in xs)) if sub_run else (f(sum(ok(low_run, f'epass-v4-isa{L}-no_both', x) for x in xs)) if f'epass-v4-isa{L}-no_both' in low_run else 'n/a')
        e5 = sum(ok(low_run, f'epass-v4-isa{L}', x) for x in xs)
        out.append(f'| {lab} | {un} | {den} | {f(v4)} | {f(v1)} | {f(best)} | {eg} | {e4} | **{f(e5)}** | {e5 - best:+d} |')
open(f'{R}/headline.md', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
