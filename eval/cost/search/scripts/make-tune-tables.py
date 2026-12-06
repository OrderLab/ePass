#!/usr/bin/env python3
"""Search driver results on Linux 6.12.120: results/tune/<set>.csv|md and results/summary_tune.md from raw epass-tune outputs
(fetched from the guest into $EVAL_COST_WORK/search/tune_raw/<set>/<id>.txt; $EVAL_COST_WORK defaults to $EVAL_RAW/cost)."""
import csv, os, re, sys, collections
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'lib'))
from parse_raw import parse, num
S = os.path.normpath(os.path.join(HERE, '..'))      # cost/search: sets/ and results/ live here
W = os.environ.get('EVAL_COST_WORK') or os.path.join(os.environ.get('EVAL_RAW') or sys.exit('EVAL_RAW is not set; run: . eval/env.sh'), 'cost')
RAW = f'{W}/search/tune_raw'
OUT = f'{S}/results/tune'
os.makedirs(OUT, exist_ok=True)
COLS = ['set', 'id', 'obj', 'prog', 'sec', 'd_veristat_insns', 'status', 'orig_ok', 'orig_processed', 'base_ok', 'base_processed', 'best_ok', 'best_processed',
        'ratio_vs_base', 'ratio_vs_orig', 'base_peak', 'best_peak', 'base_vtime_us', 'best_vtime_us', 'orig_insns', 'base_insns', 'best_insns', 'insns_added',
        'kept_sites', 'kept', 'kept_flips', 'place', 'cands', 'cands_loop', 'probed', 'loads', 'search_wall_ms', 'compile_ms', 'load_ms', 'stopped',
        'diff', 'time_orig_ns', 'time_base_ns', 'time_best_ns', 'time_ratio', 'compile_fail_trials', 'compile_fail_msg', 'orig_msg', 'complexity_outcome', 'note']
CXSETS = ('cxu', 'fl_cxu', 'combo_cxu', 'cxspu', 'fl_cxspu', 'oldu', 'fl_oldu', 'combo_oldu')
def sets_rows(name):
    p = f'{S}/sets/{name}.tsv'
    return [l.rstrip('\n').split('\t') for l in open(p)] if os.path.exists(p) else []
def ratio(a, b): return round(a / b, 3) if a and b else ''
def row_for(setname, r):
    id_, st, obj, prog, ptype, dins, note = r[:7]
    d = parse(f'{RAW}/{setname}/{id_}.txt')
    row = {c: '' for c in COLS}
    row.update(set=setname, id=id_, obj=os.path.basename(obj), prog=prog, d_veristat_insns=dins, note=note)
    if d is None or not d.get('obj'):
        row['status'] = 'not-run'; return row
    if 'error' in d:
        row['status'] = 'loader-error'; row['note'] = d['error'][:100]; return row
    g = lambda k: d.get(k, '')
    row.update(sec=g('sec'), orig_ok=g('orig_ok'), orig_processed=g('orig_processed'), base_ok=g('base_ok'), base_processed=g('base_processed'),
               best_ok=g('best_ok'), best_processed=g('best_processed'), base_peak=g('base_peak'), best_peak=g('best_peak'),
               base_vtime_us=g('base_vtime_us'), best_vtime_us=g('best_vtime_us'), orig_insns=g('orig_insns'), base_insns=g('base_insns'),
               best_insns=g('best_insns'), kept_sites=g('best_sites'), kept_flips=g('best_flips'), place=g('best_place'), cands=g('cands'),
               cands_loop=g('cands_loop'), probed=g('probed'), loads=g('loads'), search_wall_ms=g('search_wall_ms'), compile_ms=g('compile_ms'),
               load_ms=g('load_ms'), stopped=g('stopped'))
    if g('base_insns') and g('best_insns'): row['insns_added'] = int(g('best_insns')) - int(g('base_insns'))
    t0 = d['trials'][0] if d['trials'] else []
    row['orig_msg'] = t0[17][:70] if len(t0) > 17 else ''
    nosearch = g('baseline_error').startswith('candidates:')
    if setname in CXSETS:
        cx = any(k in row['orig_msg'] for k in ('too large', 'jumps', 'too complex', 'infinite loop'))
        if g('orig_ok') == '1': row['complexity_outcome'] = 'original accepted'
        elif not cx: row['complexity_outcome'] = 'original rejected for another reason (loader/BTF)'
        elif g('baseline_error') and not nosearch: row['complexity_outcome'] = 'not compilable by ePass'
        elif g('base_ok') == '1': row['complexity_outcome'] = 'accepted after ePass re-codegen alone'
        elif nosearch: row['complexity_outcome'] = 'search unsupported (subprograms), baseline rejected'
        elif g('best_ok') == '1': row['complexity_outcome'] = 'accepted after ' + ('flips' if setname.startswith('fl_') else 'forget' if not setname.startswith('combo') else 'forget+flips')
        else: row['complexity_outcome'] = 'still rejected'
    cf = [t for t in d['trials'] if len(t) > 7 and t[6] == '0']
    row['compile_fail_trials'] = len(cf)
    row['compile_fail_msg'] = cf[0][17][:60] if cf and len(cf[0]) > 17 else ''
    row['kept'] = ' '.join(f"{k[1].split('=')[1]}:{k[2]}" for k in d['kept'])
    row['diff'] = ' | '.join(' '.join(x) for x in d['diff'])
    if d['time']:
        for kv in d['time']:
            k, _, v = kv.partition('=')
            if k in ('orig_ns_total', 'base_ns_total', 'best_ns_total'): row['time_' + k.split('_')[0] + '_ns'] = v
    try:
        if row['time_base_ns'] not in ('', '-') and row['time_best_ns'] not in ('', '-'): row['time_ratio'] = round(float(row['time_best_ns']) / float(row['time_base_ns']), 3)
    except ValueError: pass
    o, b, bb = num(d, 'orig_processed'), num(d, 'base_processed'), num(d, 'best_processed')
    if g('baseline_error') and not nosearch: row['status'] = 'no-compile'; row['note'] = g('baseline_error')[:80]
    elif nosearch and g('orig_ok') == '1': row['status'] = 'no-search'; row['note'] = g('baseline_error')[:80]
    elif nosearch and g('base_ok') == '1': row['status'] = 'fixed-by-recodegen'; row['note'] = 'search unsupported: ' + g('baseline_error')[:60]
    elif nosearch: row['status'] = 'no-search'; row['note'] = g('baseline_error')[:80]
    elif g('orig_ok') != '1' and setname not in CXSETS and not setname.startswith(('fl_', 'combo_cx')): row['status'] = 'loader-cannot-load-original'
    elif g('base_ok') != '1' and g('orig_ok') == '1': row['status'] = 'baseline-regression'
    elif g('best_ok') == '1' and g('base_ok') != '1': row['status'] = 'fixed'
    elif g('best_ok') == '1' and b and bb and bb * 100 <= b * 98:
        r = b / bb
        row['status'] = 'improved>=10x' if r >= 10 else ('improved2-10x' if r >= 2 else ('improved1.1-2x' if r >= 1.1 else 'improved<1.1x'))
    elif g('base_ok') == '1' and g('orig_ok') != '1': row['status'] = 'fixed-by-recodegen'
    elif g('base_ok') != '1': row['status'] = 'still-rejected'
    else: row['status'] = 'no-gain'
    if g('best_ok') == '1' and b and bb: row['ratio_vs_base'] = ratio(b, bb)
    if g('best_ok') == '1' and o and bb and g('orig_ok') == '1': row['ratio_vs_orig'] = ratio(o, bb)
    elif g('base_ok') == '1' and g('best_ok') != '1' and o and b and g('orig_ok') == '1': row['ratio_vs_orig'] = ratio(o, b)
    return row
def write_csv(name, rows):
    with open(f'{OUT}/{name}.csv', 'w', newline='') as f:
        w = csv.DictWriter(f, COLS); w.writeheader(); w.writerows(rows)
def md_table(rows, cols):
    out = ['| ' + ' | '.join(cols) + ' |', '|' + '|'.join('---' for _ in cols) + '|']
    for r in rows: out.append('| ' + ' | '.join(str(r.get(c, '')) for c in cols) + ' |')
    return '\n'.join(out)
NAMES = ['ref100', 'bcf100u', 'cxu', 'fl_ref100', 'fl_bcf100u', 'fl_cxu', 'combo_ref100', 'combo_bcf100u', 'combo_cxu', 'ref100sp', 'fl_ref100sp', 'ref100np', 'cxspu', 'fl_cxspu', 'oldu', 'fl_oldu', 'combo_oldu']
allrows = {}
for n in NAMES:
    rr = sets_rows(n)
    if not rr: continue
    allrows[n] = [row_for(n, r) for r in rr]
    write_csv(n, allrows[n])
# expand distinct -> all rows via groups
def expand(rep_name, full_name):
    gp = f'{S}/sets/{full_name}_groups.tsv'
    if rep_name not in allrows or not os.path.exists(gp): return None
    groups = dict(l.split() for l in open(gp))
    rep = {r['id']: r for r in allrows[rep_name]}
    out = []
    for l in sets_rows(full_name):
        b = dict(rep.get(groups.get(l[0], ''), {}))
        if b:
            b.update(id=l[0], obj=os.path.basename(l[2]), note=f'same bytecode as {groups[l[0]]}'); out.append(b)
    return out
full = {'bcf100': expand('bcf100u', 'bcf100'), 'cx': expand('cxu', 'cx')}
for k, v in full.items():
    if v: write_csv(k, v)
def dist(rows): return collections.Counter(r['status'] for r in rows)
def improved(r): return r['status'].startswith('improved')
def distribution(rows):
    ok = [r for r in rows if r['status'] in ('no-gain', 'improved>=10x', 'improved2-10x', 'improved1.1-2x', 'improved<1.1x')]
    c = collections.Counter()
    for r in ok:
        x = float(r['ratio_vs_base']) if r['ratio_vs_base'] != '' else 1.0
        if improved(r):
            c['>=10x'] += x >= 10; c['2x-10x'] += 2 <= x < 10; c['1.1x-2x'] += 1.1 <= x < 2; c['2%-1.1x'] += x < 1.1
        else: c['no gain'] += 1
    return len(ok), c
SUM = ['# Search driver results on Linux 6.12.120 (generated by scripts/make-tune-tables.py)\n']
SUM.append('## Distribution of improvements (accepted programs; ratio = ePass baseline processed / after search)\n')
SUM.append('| set | evaluable | >=10x | 2x-10x | 1.1x-2x | 2%-1.1x | no gain (<2%) |'); SUM.append('|---|---|---|---|---|---|---|')
for title, rows in (('ref100 (known-good)', allrows.get('ref100')), ('bcf100 (100 rows)', full.get('bcf100')), ('bcf100 distinct bytecodes', allrows.get('bcf100u')),
                    ('flips only: ref100', allrows.get('fl_ref100')), ('flips only: bcf100 distinct', allrows.get('fl_bcf100u')),
                    ('forget+flips: ref100 (>= 1000 insns)', allrows.get('combo_ref100')), ('forget+flips: bcf100 distinct', allrows.get('combo_bcf100u')),
                    ('forget, entry function only: ref100 programs with subprograms', allrows.get('ref100sp')), ('flips, entry function only: ref100sp', allrows.get('fl_ref100sp')),
                    ('forget, entry function only: ref100 programs with callbacks', allrows.get('ref100np'))):
    if not rows: continue
    n, c = distribution([r for r in rows if r['status'] != 'not-run'])
    SUM.append(f"| {title} | {n} | {c['>=10x']} | {c['2x-10x']} | {c['1.1x-2x']} | {c['2%-1.1x']} | {c['no gain']} |")
SUM.append('')
for name, rows in list(allrows.items()) + [(k, v) for k, v in full.items() if v]:
    rows = [r for r in rows if r['status'] != 'not-run']
    if not rows: continue
    SUM.append(f'## {name}: {len(rows)} rows\n')
    SUM.append('status counts: ' + ', '.join(f'{k}={v}' for k, v in sorted(dist(rows).items())) + '\n')
    if any(r['complexity_outcome'] for r in rows):
        SUM.append('complexity outcome: ' + ', '.join(f'{k}={v}' for k, v in sorted(collections.Counter(r['complexity_outcome'] for r in rows).items())) + '\n')
    cols = ['id', 'obj', 'prog', 'sec', 'status', 'orig_processed', 'base_processed', 'best_processed', 'ratio_vs_base', 'ratio_vs_orig', 'base_peak', 'best_peak', 'base_vtime_us', 'best_vtime_us',
            'insns_added', 'kept_sites', 'kept_flips', 'kept', 'cands', 'probed', 'loads', 'search_wall_ms', 'stopped', 'time_ratio', 'complexity_outcome', 'note']
    with open(f'{OUT}/{name}.md', 'w') as f:
        f.write(f'# {name}\n\n' + md_table(rows, cols) + '\n')
    SUM.append(f'(per-program table: results/tune/{name}.md, .csv)\n')
# differential test and run time
SUM.append('## Differential BPF_PROG_TEST_RUN and run-time ratio (tuned / baseline, kernel-timed, 42 inputs), programs with kept sites or flips\n')
drows = []
for n, rows in allrows.items():
    for r in rows:
        if r['status'] != 'not-run' and (r['kept_sites'] not in ('', '0') or r['kept_flips'] not in ('', '0')): drows.append(dict(r, set=n))
SUM.append(md_table([{'set': r['set'], 'id': r['id'], 'prog': r['prog'], 'status': r['status'], 'sites': r['kept_sites'], 'flips': r['kept_flips'], 'time_ratio': r['time_ratio'], 'diff': r['diff'][:230]} for r in drows],
                    ['set', 'id', 'prog', 'status', 'sites', 'flips', 'time_ratio', 'diff']) + '\n')
open(f'{S}/results/summary_tune.md', 'w').write('\n'.join(SUM))
print('\n'.join(SUM)[:6000])
