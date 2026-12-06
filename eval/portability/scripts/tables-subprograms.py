#!/usr/bin/env python3
"""ePass with subprogram support and the repair passes on the older kernels; reference = Linux 6.12.118 (Debian 13).

usage: python3 -I tables-subprograms.py <results-dir> [--suffix X] [--ptag TAG] [--kernels k1,k2]
       reads <results-dir>/<k>/matrix.csv (the base flow, made by classify.py) and writes <results-dir>/subprograms<suffix>.md and
       <results-dir>/regressions<suffix>.csv. Optional: PORT_EARLIER_RES = directory with <k>/matrix.csv of the earlier ePass core (no
       bpf-to-bpf calls); without it the "before" columns are empty.

The ePass tag of kernel k is  epass-v4-isa<L>  with L = 3 (5.4, 5.10, 5.15, 6.1) or 4 (6.8, 6.12); --ptag overrides the
ePass tag used for the 'now' column.
"""
import csv, collections, re, sys, os
if len(sys.argv) < 2:
    sys.exit('usage: python3 -I tables-subprograms.py <results-dir> [--suffix X] [--ptag TAG] [--kernels k1,k2]')
R = sys.argv[1]; EARLIER = os.environ.get('PORT_EARLIER_RES', '')
KERNELS = [('u2004', 'Ubuntu 20.04', 3), ('d11', 'Debian 11', 3), ('u2204', 'Ubuntu 22.04', 3), ('d12', 'Debian 12', 3),
           ('u2404', 'Ubuntu 24.04', 4), ('d13', 'Debian 13', 4)]
args = sys.argv[2:]
suffix = ''; ptag = None
while args:
    a = args.pop(0)
    if a == '--suffix': suffix = args.pop(0)
    elif a == '--ptag': ptag = args.pop(0)
    elif a == '--kernels':
        sel = args.pop(0).split(',')
        KERNELS = [k for k in KERNELS if k[0] in sel]
ALLPASSES = ['stack_promote', 'zext_args', 'frame_align', 'ptr_bool', 'edge_eq', 'ext_cse', 'ctx_cse', 'undef_init', 'zext_elim']

def load(path):
    d = collections.defaultdict(dict)
    for r in csv.DictReader(open(path)): d[r['tag']][(r['obj'], r['prog'])] = r
    return d
gref = load(f'{R}/d13/matrix.csv')
ref = {x for x, r in gref['stock-v4'].items() if r['stage'] == 'ok'}
suite = lambda x: x[0].split('/')[0]
SETS = {'real tools (lbt+boot)': sorted(x for x in ref if suite(x) in ('lbt', 'boot')),
        'kernel selftests': sorted(x for x in ref if suite(x) == 'st'),
        'micro-programs': sorted(x for x in ref if suite(x) == 'mod'),
        'all': sorted(ref)}
new = {}; old = {}
for k, _, _ in KERNELS:
    if os.path.exists(f'{R}/{k}/matrix.csv'):
        new[k] = load(f'{R}/{k}/matrix.csv'); old[k] = load(f'{EARLIER}/{k}/matrix.csv') if EARLIER and os.path.exists(f'{EARLIER}/{k}/matrix.csv') else collections.defaultdict(dict)
KS = [(k, lab, L) for k, lab, L in KERNELS if k in new]
def etag(k, L): return ptag or f'epass-v4-isa{L}'
ok = lambda d, t, x: d.get(t, {}).get(x, {}).get('stage') == 'ok'
out = []; P = out.append
def norm(s): return re.sub(r'\d+', 'N', s)

# ---------------------------------------------------------------- S1
P(f'# ePass with subprogram support and the repair passes on older kernels; reference set = programs accepted by Linux 6.12.118 with the -mcpu=v4 object ({len(ref)} programs)\n')
P('Every number is a verdict of the kernel in the row, measured by `run-kernel.sh base` in a guest booted from the distribution image. '
  '"ePass before" = the earlier core (no bpf-to-bpf calls; empty unless PORT_EARLIER_RES is set); "ePass now" = subprograms, callbacks, may_goto, eight repair passes' + (f' with ePass tag `{ptag}`' if ptag else '') + '. '
  'ePass lowers the v4 object to the kernel level L (v3 for 5.4-6.1, v4 for 6.8/6.12).\n')
P('\n## S1. Accepted programs: v4 object, clang rebuilds, ePass before and now\n')
for pn, xs in SETS.items():
    if pn == 'micro-programs': continue
    P(f'\n### {pn}: {len(xs)} reference programs\n')
    P('| kernel | uname | class (i) rejections (excluded) | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass before (earlier core) | **ePass now** | ePass now + best clang | **ePass now vs best clang** |')
    P('|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|')
    for k, lab, L in KS:
        d, o = new[k], old[k]; et = etag(k, L)
        un = next(iter(d['stock-v4'].values()))['kernel']
        ci = sum(1 for x in xs if d['stock-v4'][x]['stage'] != 'ok' and d['stock-v4'][x]['cls'] == 'i')
        den = len(xs) - ci
        a4 = sum(ok(d, 'stock-v4', x) for x in xs); a1 = sum(ok(d, 'stock-v1', x) for x in xs)
        best = sum(any(ok(d, t, x) for t in ('stock-v4', 'stock-v3', 'stock-v2', 'stock-v1')) for x in xs)
        eb = sum(ok(o, f'epass-v4-isa{L}', x) for x in xs)
        en = sum(ok(d, et, x) for x in xs)
        both = sum(any(ok(d, t, x) for t in ('stock-v4', 'stock-v3', 'stock-v2', 'stock-v1', et)) for x in xs)
        f = lambda v: f'{v} ({100*v/den:.0f}%)' if den else '-'
        cmpv = 'better' if en > best else 'equal' if en == best else 'worse'
        P(f"| {lab} | {un} | {ci} | {den} | {f(a4)} | {f(a1)} | {f(best)} | {f(eb)} | **{f(en)}** | {f(both)} | {cmpv} ({en - best:+d}) |")

# ---------------------------------------------------------------- S2 fallbacks
P('\n\n## S2. What ePass does with the reference programs: status and fallback reasons (ePass now, native-ISA row; before = earlier core)\n')
P('status: applied = ePass output submitted; fallback = ePass refused, the original v4 object is loaded; - = ePass not reached (libbpf failed before loading: class (i)).\n')
statuses = ['applied', 'fallback', 'rejected', '-', '']
P('| kernel | ' + ' | '.join(f'{s or "(none)"} before' for s in statuses[:3] + ['-']) + ' | ' + ' | '.join(f'{s or "(none)"} now' for s in statuses[:3] + ['-']) + ' |')
P('|---|' + '---:|' * 8)
for k, lab, L in KS:
    d, o = new[k], old[k]; et = etag(k, L)
    cb = collections.Counter(o.get(f'epass-v4-isa{L}', {}).get(x, {}).get('epass') or '-' for x in sorted(ref) if o); cn = collections.Counter(d[et][x]['epass'] or '-' for x in sorted(ref))
    P(f'| {lab} | ' + ' | '.join(str(cb[s]) for s in ('applied', 'fallback', 'rejected', '-')) + ' | ' + ' | '.join(str(cn[s]) for s in ('applied', 'fallback', 'rejected', '-')) + ' |')
P('\nFallback reasons (reference programs; digits normalised):\n')
reasons = collections.defaultdict(lambda: collections.Counter())
for k, lab, L in KS:
    for tagname, dd, col in (('before', old[k], f'epass-v4-isa{L}'), ('now', new[k], etag(k, L))):
        for x in ref:
            r = dd.get(col, {}).get(x)
            if r and r['epass'] == 'fallback':
                reasons[norm(r['epass_detail'])[:100]][(k, tagname)] += 1
P('| reason | ' + ' | '.join(f'{lab} {t}' for k, lab, L in KS for t in ('before', 'now')) + ' |')
P('|---|' + '---:|' * (2 * len(KS)))
for rsn, c in sorted(reasons.items(), key=lambda kv: -sum(kv[1].values())):
    P(f'| {rsn} | ' + ' | '.join(str(c.get((k, t), 0)) for k, lab, L in KS for t in ('before', 'now')) + ' |')

# ---------------------------------------------------------------- S3 regressions
P('\n\n## S3. Regressions\n')
P('"strict regression" = the kernel accepts the stock -mcpu=v4 object but rejects the ePass output. '
  '"lost to a rebuild" = the kernel accepts the program as built by clang at some -mcpu (v1..v4) but rejects the ePass(v4 object) result; '
  'split into ePass fell back (refused, original loaded; not a regression of the output) and ePass applied (the kernel rejects ePass\'s output).\n')
P('| kernel | scope | strict regressions (ePass applied) | lost to a rebuild: ePass fell back | lost to a rebuild: ePass applied, output rejected | of those: also rejected by the v4 object (ISA etc.) | of those: v4 object accepted (strict) |')
P('|---|---|---:|---:|---:|---:|---:|')
reg_rows = []
for k, lab, L in KS:
    d = new[k]; et = etag(k, L)
    for scope, xs in (('reference set', sorted(ref)), ('all corpus programs', sorted(d['stock-v4']))):
        strict = [x for x in xs if ok(d, 'stock-v4', x) and not ok(d, et, x)]
        lost = [x for x in xs if any(ok(d, t, x) for t in ('stock-v4', 'stock-v3', 'stock-v2', 'stock-v1')) and not ok(d, et, x)]
        fb = [x for x in lost if d[et][x]['epass'] == 'fallback']
        ap = [x for x in lost if d[et][x]['epass'] != 'fallback']
        P(f'| {lab} | {scope} | {len(strict)} | {len(fb)} | {len(ap)} | {len(ap) - sum(1 for x in ap if ok(d, "stock-v4", x))} | {sum(1 for x in ap if ok(d, "stock-v4", x))} |')
        if scope == 'reference set':
            for x in lost:
                r = d[et][x]
                reg_rows.append([k, x[0], x[1], 'strict' if ok(d, 'stock-v4', x) else 'lost', r['epass'], norm(r['epass_detail'])[:60], r['errline'][:110],
                                 ' '.join(t for t in ('stock-v4', 'stock-v3', 'stock-v2', 'stock-v1') if ok(d, t, x))])
P('\nWhy the ePass output of a program a rebuild loads is rejected (reference set; ePass applied; grouped by kernel, cause and, where a pass is responsible, the pass).')
P('Pass attribution: the program loads when one pass is switched off (`epass-v4-isaL-no_<pass>`); `nopasses` = all nine repair passes off; `nosub` = subprogram support off (calls fall back).\n')
P('| kernel | cause | programs | accepted by clang at | pass whose removal fixes it | nopasses fixes | examples |')
P('|---|---|---:|---|---|---|---|')
blame = collections.Counter(); groups = collections.defaultdict(list)
for k, lab, L in KS:
    d = new[k]; et = etag(k, L)
    if f'epass-v4-isa{L}-nopasses' not in d: continue
    for x in sorted(ref):
        if ok(d, et, x) or d[et][x]['epass'] == 'fallback': continue
        if not any(ok(d, t, x) for t in ('stock-v4', 'stock-v3', 'stock-v2', 'stock-v1')): continue
        fixed = [p for p in ALLPASSES if ok(d, f'epass-v4-isa{L}-no_{p}', x)]
        npz = ok(d, f'epass-v4-isa{L}-nopasses', x)
        feat = d['stock-v4'][x]['feat_orig']
        cause = 'fetching atomic (no plain-xadd form; lowering (a))' if 'atomic_fetch' in feat and 'atomic' in d[et][x]['errline'].lower() + d[et][x]['sub'] + d[et][x]['errline'] or ('atomic_fetch' in feat and d[et][x]['cls'] == 'ii') else d[et][x]['cls'] + ': ' + (d[et][x]['errline'][:55])
        key = (k, cause, ' '.join(t[6:] for t in ('stock-v4', 'stock-v3', 'stock-v2', 'stock-v1') if ok(d, t, x)), ', '.join(fixed) or '-', 'yes' if npz else 'no')
        groups[key].append(f'{x[0].split("/")[1].replace(".bpf.o", "")}:{x[1]}')
        blame[(k, ', '.join(fixed) or ('only all passes off' if npz else 'not a pass (lift / codegen / ISA lowering)'))] += 1
for (k, cause, at, fixed, npz), xs in sorted(groups.items()):
    P(f'| {k} | {cause} | {len(xs)} | {at} | {fixed} | {npz} | {", ".join(xs[:3])}{" ..." if len(xs) > 3 else ""} |')
P('\nBlame summary (programs, all causes):\n')
P('| kernel | responsible | programs |'); P('|---|---|---:|')
for (k, c), n in sorted(blame.items()): P(f'| {k} | {c} | {n} |')

# ---------------------------------------------------------------- S4 vs rebuilds
P('\n\n## S4. Bytecode down-leveler (ePass now, v4 object) vs rebuilding from source at a lower -mcpu (reference set; per program)\n')
P('rebuild = the program built by clang at the best -mcpu in {v1,v2,v3,v4} for that kernel (a per-program oracle: the most favourable rebuild); v1 / v3 = a single -mcpu for the whole corpus.\n')
for pn, xs in SETS.items():
    P(f'\n### {pn}: {len(xs)} programs\n')
    P('| kernel | both load | ePass only | best-rebuild only | neither | ePass only vs -mcpu=v1 | v1-rebuild only | ePass only vs -mcpu=v3 | v3-rebuild only |')
    P('|---|---:|---:|---:|---:|---:|---:|---:|---:|')
    for k, lab, L in KS:
        d = new[k]; et = etag(k, L)
        c = collections.Counter()
        for x in xs:
            e = ok(d, et, x); b = any(ok(d, t, x) for t in ('stock-v4', 'stock-v3', 'stock-v2', 'stock-v1'))
            c['both' if e and b else 'e' if e else 'b' if b else 'n'] += 1
            v1 = ok(d, 'stock-v1', x); v3 = ok(d, 'stock-v3', x)
            if e and not v1: c['e1'] += 1
            if v1 and not e: c['b1'] += 1
            if e and not v3: c['e3'] += 1
            if v3 and not e: c['b3'] += 1
        P(f"| {lab} | {c['both']} | {c['e']} | {c['b']} | {c['n']} | {c['e1']} | {c['b1']} | {c['e3']} | {c['b3']} |")

P('\n\n## S5. Why do the two differ? Programs where only one side loads (reference set, all populations)\n')
P('"ePass only": first error of the best rebuild (the class of failure that rebuilding does not remove); "rebuild only": ePass status/detail or kernel error after ePass.\n')
for k, lab, L in KS:
    d = new[k]; et = etag(k, L)
    eo = collections.Counter(); ro = collections.Counter(); eo_s = collections.Counter(); ro_s = collections.Counter()
    for x in sorted(ref):
        e = ok(d, et, x); okt = [t for t in ('stock-v1', 'stock-v2', 'stock-v3', 'stock-v4') if ok(d, t, x)]
        if e and not okt:
            r = d['stock-v1'].get(x) or d['stock-v4'][x]
            eo[(r['cls'], r['sub'][:40] if r['cls'] in ('i', 'ii') else 'other')] += 1; eo_s[suite(x)] += 1
        if okt and not e:
            r = d[et][x]
            ro[(r['epass'] or '-', norm(r['epass_detail'])[:50] if r['epass'] == 'fallback' else (r['cls'] + ':' + r['sub'][:30]))] += 1; ro_s[suite(x)] += 1
    P(f'\n**{lab}** - ePass only: {sum(eo.values())} {dict(eo_s)}; rebuild only: {sum(ro.values())} {dict(ro_s)}\n')
    if eo:
        P('ePass only, why the rebuild fails (class, sub-class of the -mcpu=v1 build\'s first error): ' + '; '.join(f'{n}x {a}/{b}' for (a, b), n in eo.most_common()))
    if ro:
        P('\nrebuild only, why ePass does not load it: ' + '; '.join(f'{n}x {a}/{b}' for (a, b), n in ro.most_common()))

# ---------------------------------------------------------------- S6 ablations
P('\n\n## S6. Ablations (reference set, accepted programs; native-ISA row)\n')
P('| kernel | default | nosubprog (calls fall back, as in the earlier core) | all nine repair passes off | ' + ' | '.join('no ' + p for p in ALLPASSES) + ' |')
P('|---|---:|---:|---:|' + '---:|' * len(ALLPASSES))
for k, lab, L in KS:
    d = new[k]; et = etag(k, L)
    if f'epass-v4-isa{L}-nosub' not in d: continue
    cnt = lambda t: str(sum(ok(d, t, x) for x in ref)) if t in d else 'n/a'
    row = [cnt(et), cnt(f'epass-v4-isa{L}-nosub'), cnt(f'epass-v4-isa{L}-nopasses')] + [cnt(f'epass-v4-isa{L}-no_{p}') for p in ALLPASSES]
    P(f'| {lab} | ' + ' | '.join(row) + ' |')

# ---------------------------------------------------------------- S7 instruction counts
P('\n\n## S7. Output size: ePass(v4 object -> isa) instructions / clang-built object at the same level (programs loaded by both and compiled by ePass)\n')
import statistics
P('| kernel | pairs | median | mean | vs -mcpu |'); P('|---|---:|---:|---:|---|')
for k, lab, L in KS:
    d = new[k]; et = etag(k, L); ct = f'stock-v{L}'
    rat = []
    for x in sorted(ref):
        a, b = d[et].get(x), d[ct].get(x)
        if a and b and a['stage'] == 'ok' and b['stage'] == 'ok' and a['epass'] == 'applied' and int(b['orig_insns'] or 0) > 0:
            rat.append(int(a['final_insns']) / int(b['orig_insns']))
    if rat: P(f'| {lab} | {len(rat)} | {statistics.median(rat):.3f} | {statistics.mean(rat):.3f} | v{L} |')

with open(f'{R}/regressions{suffix}.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['kernel', 'obj', 'prog', 'kind', 'epass_status', 'epass_detail', 'errline', 'accepted_stock_at']); w.writerows(reg_rows)
open(f'{R}/subprograms{suffix}.md', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
