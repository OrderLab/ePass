#!/usr/bin/env python3
"""Build results/table_repair.md, results/headroom.md and results/repair_cells.csv from the raw data.
inputs per guest g in (g612d g66b g6666):
  results/raw/step1.<g>.stock.txt (+step2.de25344.<g>.stock.txt)   original objects, stock loader (ytload-stock)
  results/raw/step3a.<g>.txt                                        default pipeline (hook, no lifter option), ytload-epass
  results/tune.<g>.csv                                              epass-tune (forget search; all 4 big programs of each release object)
  results/raw/step3c.<g>.txt                                        hook-path load of the tuned popts (ytload-epass, per-program LIBBPF_EPASS_POPT_<prog>)
"""
import csv, os, sys, collections
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
Y = os.path.normpath(os.path.join(HERE, '..')) + '/'    # cost/tracexec: results/ and scripts/ live here
X = (os.environ.get('EVAL_COST_WORK') or os.path.join(os.environ.get('EVAL_RAW') or sys.exit('EVAL_RAW is not set; run: . eval/env.sh'), 'cost')) + '/tracexec/'   # raw inputs (large, not committed)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import parse_raw, parse_hook
R = X + 'results/raw/'
G = [('g6666', '6.6.66'), ('g66b', '6.6.163'), ('g612d', '6.12.120')]
BIG = ['sys_execve', 'sys_execveat', 'compat_sys_execve', 'compat_sys_execveat']
CN = {'de25344': 'v0.8.0', 'e50de2f': 'e50de2f (pre-#106)', '71dc053': '71dc053 (#106)'}

def orig_data(g):
    d = collections.defaultdict(dict)
    files = [R + 'step1.%s.stock.txt' % g, R + 'step2.de25344.%s.stock.txt' % g]
    for f in files:
        if os.path.exists(f):
            for r in parse_raw.parse(f): d[r['obj']][r['prog']] = r
    return d

def hook_data(g, name):
    f = R + name % g
    return parse_hook.parse(f) if os.path.exists(f) else {}

def tune_data(g, tsuf=''):
    f = Y + 'results/tune.%s%s.csv' % (g, tsuf)
    d = collections.defaultdict(dict)
    if os.path.exists(f):
        for r in csv.DictReader(open(f), delimiter='\t'): d[r['label']][r['prog']] = r
    return d

def num(x, default=None):
    try: return int(x)
    except Exception: return default

def label(o):
    c, cl, b = o.split('_')
    return c, int(cl[1:]), b

def build(sfx, tsuf, h3c):
    rows = []
    for g, kern in G:
        od, ho, td, hv = orig_data(g), hook_data(g, 'step3a.%s.txt'), tune_data(g, tsuf), hook_data(g, h3c)
        for o in sorted(od):
            if not o.endswith(sfx): continue
            c, cl, b = label(o)
            big = [od[o][p] for p in BIG]
            failing = any(x['rc'] != 0 for x in big)
            row = dict(kernel=kern, obj=o, commit=c, clang=cl, orig_fail=int(failing),
                       orig_max=max(x['processed'] for x in big), orig_insns=max(x['insns'] for x in big))
            # default pipeline
            h = ho.get(o, {})
            hb = [h[p] for p in BIG if p in h]
            row['dp_compiled'] = sum(1 for x in hb if x.get('epass') == 'compiled')
            row['dp_ok'] = sum(1 for x in hb if x.get('rc') == 0)
            row['dp_max'] = max((x['processed'] for x in hb if x.get('rc') == 0), default=None)
            # tuner
            t = td.get(o, {})
            tb = [t[p] for p in BIG if p in t]
            row['tn'] = len(tb)
            row['tn_ok'] = sum(1 for x in tb if x.get('best_ok') == '1')
            row['tn_max'] = max((num(x['best_processed']) for x in tb if x.get('best_ok') == '1'), default=None)
            row['tn_sites'] = '/'.join(str(num(x.get('best_sites'), 0)) for x in tb)
            row['tn_loads'] = sum(num(x.get('loads'), 0) for x in tb)
            row['tn_wall_s'] = round(sum(num(x.get('search_wall_ms'), 0) for x in tb) / 1000.0, 1)
            row['tn_base_orig_ok'] = sum(1 for x in tb if x.get('orig_ok') == '1')
            row['tn_orig_max'] = max((num(x['orig_processed']) for x in tb), default=None)
            row['tn_base_max'] = max((num(x['base_processed']) for x in tb if x.get('base_ok') == '1'), default=None)
            row['tn_base_ok'] = sum(1 for x in tb if x.get('base_ok') == '1')
            ins_o = max((num(x['orig_insns']) for x in tb), default=None)
            ins_b = max((num(x['base_insns']) for x in tb), default=None)
            ins_t = max((num(x['best_insns']) for x in tb if x.get('best_ok') == '1'), default=None)
            row['ins_orig'], row['ins_base'], row['ins_tuned'] = ins_o, ins_b, ins_t
            row['stack_full'] = sum(num(x.get('stack_full'), 0) for x in tb)
            # hook-path verification of the tuned popts
            v = hv.get(o, {})
            vb = [v[p] for p in v if p in BIG]
            row['hv_n'] = len(v)
            row['hv_ok'] = sum(1 for x in v.values() if x.get('rc') == 0)
            row['hv_big_ok'] = sum(1 for x in vb if x.get('rc') == 0)
            row['hv_max'] = max((x['processed'] for x in vb if x.get('rc') == 0), default=None)
            row['hv_insns'] = max((x.get('insns') for x in vb), default=None)
            rows.append(row)
    return rows
rows = build('_rel', '', 'step3c.%s.txt')
rows_dbg = build('_debug', '.dbg', 'step3c.dbg.%s.txt')

keys = list(rows[0].keys()) if rows else []
with open(Y + 'results/repair_cells.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=keys, delimiter='\t'); w.writeheader(); [w.writerow(r) for r in rows]
with open(Y + 'results/repair_cells_debug.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=keys, delimiter='\t'); w.writeheader(); [w.writerow(r) for r in rows_dbg]

def f(x): return '-' if x is None else format(x, ',')

out = ['# ePass repair of the rejected (object, kernel) cells, userspace only, no source change\n']
out.append('Objects: the release builds (flags of build.rs, no -mcpu) of tracexec at v0.8.0 (de25344), e50de2f and 71dc053 with clang 17-21. The four big programs of each object are `sys_execve`, `sys_execveat`, `compat_sys_execve`, `compat_sys_execveat` '
           '(the other six always load). A cell is repaired when all four load. Kernels: vanilla 6.6.66, 6.6.163, 6.12.120, verifier JIT on, root loader. Debug builds (`-DEBPF_DEBUG`): not repaired, ePass falls back (see below).\n')
out.append('* **orig**: stock libbpf, loader configuration of tracexec (rodata `follow_fork=1`, `tracee_pid`, `max_num_cpus`, `cache` map size); processed = heaviest of the 4 programs, 1,000,001 = limit reached (E2BIG).')
out.append('* **(a) default pipeline**: the repository\'s ePass (no lifter option) through the libbpf hook (`LIBBPF_ENABLE_EPASS=1`), no search; n/4 = programs ePass compiled, ok = programs the kernel accepts.')
out.append('* **(b) tuned**: the `forget` search (`epass-tune -b 300 -s 240`, one search per program, kernel verifier as oracle) on top of the baseline `!phi`; numbers from the search driver (rodata at its defaults, +/-125 insns against the loader configuration). '
           '**verified** = the tuned directives loaded again through the libbpf hook with the tracexec loader configuration (`ytload-epass`, per-program `LIBBPF_EPASS_POPT_<prog>`): n/4 big programs accepted, heaviest processed.')
out.append('* **(a-prime) baseline**: the search driver own baseline, ePass re-encoding with the pass `phi` off (`!phi`) and no forgetting: ok = programs the kernel accepts.')
out.append('* sites = forget sites kept per program (sys_execve/sys_execveat/compat_sys_execve/compat_sys_execveat); loads and search time are summed over the four programs (each search on the guest, shared host: wall time is noisy); insns = largest program, original -> tuned bytecode length.\n')
out.append('| kernel | commit | clang | orig | (a) default pipeline | (a-prime) baseline `!phi` (no forgetting) | (b) tuned: ok/4, heaviest | verified | sites | loads | search s | insns orig -> tuned |')
out.append('|---|---|---|---|---|---|---|---|---|---|---|---|')
for r in rows:
    if not r['orig_fail']: continue
    out.append('| %s | %s | %d | E2BIG (>1,000,000) | n/4=%d/4, ok=%d/4%s | ok=%d/4%s | %d/4, %s | %s | %s | %s | %s | %s -> %s |' % (
        r['kernel'], CN[r['commit']], r['clang'], r['dp_compiled'], r['dp_ok'], (', heaviest %s' % f(r['dp_max'])) if r['dp_max'] else '',
        r['tn_base_ok'], (', heaviest %s' % f(r['tn_base_max'])) if r['tn_base_max'] else '',
        r['tn_ok'], f(r['tn_max']), ('%d/4, %s' % (r['hv_big_ok'], f(r['hv_max']))) if r['hv_n'] else 'not run', r['tn_sites'], r['tn_loads'], r['tn_wall_s'], f(r['ins_orig']), f(r['ins_tuned'])))

# aggregate summary
out.append('')
out.append('## Summary per kernel (release objects)\n')
out.append('| kernel | cells | rejected by the stock kernel | repaired by the default pipeline | repaired by the baseline `!phi` alone | repaired by the search | verified through the libbpf hook | tuned processed (heaviest program) | loads per cell | search s per cell |')
out.append('|---|---|---|---|---|---|---|---|---|---|')
for g, kern in G:
    rs = [r for r in rows if r['kernel'] == kern]
    fl = [r for r in rs if r['orig_fail']]
    if not fl: continue
    tn = [r for r in fl if r['tn_ok'] == 4]
    tm = [r['tn_max'] for r in tn if r['tn_max']]
    out.append('| %s | %d | %d | %d | %d | %d | %d | %s-%s | %d-%d | %.0f-%.0f |' % (kern, len(rs), len(fl), sum(1 for r in fl if r['dp_ok'] == 4), sum(1 for r in fl if r['tn_base_ok'] == 4), len(tn), sum(1 for r in fl if r['hv_big_ok'] == 4),
        f(min(tm)) if tm else '-', f(max(tm)) if tm else '-', min(r['tn_loads'] for r in tn), max(r['tn_loads'] for r in tn), min(r['tn_wall_s'] for r in tn), max(r['tn_wall_s'] for r in tn)))
# lifter coverage
nt = hook_data('g6666', 'step3a.%s.txt')
def cov(d, objs):
    c = collections.Counter()
    for o in objs:
        for p in BIG:
            x = d.get(o, {}).get(p)
            if x: c[x.get('epass') if x.get('epass') == 'compiled' else 'fallback: ' + x.get('reason', '?')[:150]] += 1
    return c
out.append('\n## Lifter coverage of the four big programs (fallback = ePass loads the original; reasons from the hook log; objects x 4 programs)\n')
out.append('| objects | options | compiled | fallback and reason |')
out.append('|---|---|---|---|')
for name, objs in (('15 release', [o for o in nt if o.endswith('_rel')]), ('15 debug (`-DEBPF_DEBUG`)', [o for o in nt if o.endswith('_debug')])):
    for opt, d in (('default pipeline, no lifter option', nt),):
        c = cov(d, objs)
        out.append('| %s | %s | %d | %s |' % (name, opt, c.get('compiled', 0), '; '.join('%d x %s' % (v, k[10:]) for k, v in c.items() if k != 'compiled') or '-'))
out.append('\nThe repository\'s lifter bounds how far each function reaches below its pointer arguments (frame-reach analysis), so a spill slot fits in every release program. The debug builds still fall back on the combined-stack check: their call chains are within a few bytes of the verifier\'s 512-byte limit and ePass\'s own slots could push them over (the check is conservative).')
# debug builds
out.append('\n## Debug builds (`-DEBPF_DEBUG`): the same procedure\n')
out.append('A cell is repaired when all four big programs load. "compiled" = programs ePass compiled with the default pipeline (of 4 per object); the search of a program that does not compile ends at its first step (`combined stack of a call chain`). Verified = the tuned directives loaded again through the libbpf hook.\n')
out.append('| kernel | commit | clang | orig | (a) default pipeline | (b) tuned: ok/4, heaviest | verified | sites | loads | insns orig -> tuned |')
out.append('|---|---|---|---|---|---|---|---|---|---|')
for r in rows_dbg:
    if not r['orig_fail']: continue
    if r['tn_ok'] == 4:
        out.append('| %s | %s | %d | E2BIG (>1,000,000) | n/4=%d/4, ok=%d/4%s | %d/4, %s | %s | %s | %s | %s -> %s |' % (
            r['kernel'], CN[r['commit']], r['clang'], r['dp_compiled'], r['dp_ok'], (', heaviest %s' % f(r['dp_max'])) if r['dp_max'] else '',
            r['tn_ok'], f(r['tn_max']), ('%d/4, %s' % (r['hv_big_ok'], f(r['hv_max']))) if r['hv_n'] else 'not run', r['tn_sites'], r['tn_loads'], f(r['ins_orig']), f(r['ins_tuned'])))
out.append('')
out.append('| kernel | debug cells | rejected by the stock kernel | compiled by the default pipeline (programs, of 60) | rejected cells repaired by the default pipeline | rejected cells repaired by the search | verified through the libbpf hook | not repairable: ePass does not compile (cells) |')
out.append('|---|---|---|---|---|---|---|---|')
for g, kern in G:
    rs = [r for r in rows_dbg if r['kernel'] == kern]
    fl = [r for r in rs if r['orig_fail']]
    if not rs: continue
    out.append('| %s | %d | %d | %d | %d | %d | %d | %d |' % (kern, len(rs), len(fl), sum(r['dp_compiled'] for r in rs), sum(1 for r in fl if r['dp_ok'] == 4), sum(1 for r in fl if r['tn_ok'] == 4),
        sum(1 for r in fl if r['hv_big_ok'] == 4), sum(1 for r in fl if r['dp_compiled'] == 0)))
open(Y + 'results/table_repair.md', 'w').write('\n'.join(out) + '\n')

# headroom: all cells that load
h = ['# Headroom of the cells that load, stock versus tuned (insns processed by the verifier; limit 1,000,000)\n']
h.append('Heaviest of the 4 big programs. stock = original object (search driver\'s load, default rodata), baseline = ePass re-encoding without forgetting (`!phi`), tuned = after the `forget` search. headroom = 1,000,000 / processed. '
         'Kernels: 6.6.163 and 6.12.120 (6.6.66: no cell loads).\n')
h.append('| kernel | commit | clang | stock | headroom | baseline | tuned | headroom | tuned/stock | sites | loads | search s |')
h.append('|---|---|---|---|---|---|---|---|---|---|---|---|')
for r in rows:
    if r['orig_fail'] or not r['tn']: continue
    st, tu = r['tn_orig_max'], r['tn_max']
    h.append('| %s | %s | %d | %s | %.2fx | %s | %s | %.1fx | %.3f | %s | %s | %s |' % (r['kernel'], CN[r['commit']], r['clang'], f(st), 1e6 / st, (f(r['tn_base_max']) if r['tn_base_max'] else 'rejected (E2BIG)'), f(tu), (1e6 / tu) if tu else 0, (tu / st) if tu and st else 0, r['tn_sites'], r['tn_loads'], r['tn_wall_s']))
open(Y + 'results/headroom.md', 'w').write('\n'.join(h) + '\n')
print(len(rows), 'cells;', sum(r['orig_fail'] for r in rows), 'failing')

# PROVENANCE_HOOK
import re as _re
for _f in ('results/table_repro.md','results/table_repair.md','results/headroom.md','results/behaviour.md','results/flips.md'):
    _p = Y + _f
    try: _t = open(_p).read()
    except OSError: continue
    if 'Provenance (applies' in _t: continue
    _a, _b = _t.split('\n', 1)
    open(_p, 'w').write(_a + '\n\n' + open(Y + 'scripts/provenance.md').read() + '\n' + _b.lstrip('\n'))
