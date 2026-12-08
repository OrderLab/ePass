#!/usr/bin/env python3
"""table-a.py SETFILE EARLIER OUT_PREFIX RAWDIR...

Table A: per program the stock load (libbpf without the section), the best record set of the earlier measurement
(reference/earlier.tsv), and the pipeline (records found by `epass-tune --records`, written into the object, loaded by
the repository's libbpf through an ordinary loader). RAWDIR = $HINTS_REAL_WORK/raw/<run> directories with out/search,
out/load. Writes OUT_PREFIX.tsv (per program) and OUT_PREFIX.md (per set, then the rows where the pipeline is worse).

"repaired" = stock rejects, accepted; "improved" = stock loads, count at least 2 % lower. Pipeline against the
earlier measurement: tie within +-2 %, worse / better beyond."""
import csv, os, re, statistics, sys

setfile, exp_rows, prefix = sys.argv[1], sys.argv[2], sys.argv[3]
raws = sys.argv[4:]


def kv(s):
    return dict(re.findall(r'(\w+)=("[^"]*"|\S+)', s))


def num(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None


exp = {r['pid']: r for r in csv.DictReader(open(exp_rows), delimiter='\t')}
rows = list(csv.DictReader(open(setfile), delimiter='\t'))
out = []
for r in rows:
    pid = r['set'] + '__' + r['id']
    epid = ('ref100sp__' + r['id']) if r['set'] == 'iter4' else pid
    d = None
    for rd in raws:
        if os.path.exists('%s/out/search/%s.txt' % (rd, pid)):
            d = rd
            break
    row = dict(set=r['set'], id=r['id'], prog=r['prog'], obj=r['obj'])
    e = exp.get(epid, {})
    row['exp_stock_ok'] = e.get('stock_ok')
    row['exp_stock'] = num(e.get('stock'))
    row['exp_best'] = num(e.get('best')) if e.get('best_ok') == '1' else None
    row['exp_rewrite'] = num(e.get('rewrite')) if e.get('rewrite_ok') == '1' else None
    if d is None:
        row['status'] = 'not run'
        out.append(row)
        continue
    summ = {}
    hints = 0
    for line in open('%s/out/search/%s.txt' % (d, pid)):
        f = line.rstrip('\n').split('\t')
        if f[0] == 'SUMMARY':
            summ = dict(x.split('=', 1) for x in f[3:] if '=' in x)
            if len(f) > 2 and f[2] == 'ERROR':
                summ = {'error': f[3] if len(f) > 3 else 'error'}
        elif f[0] == 'HINT':
            hints += 1
    st = kv(open('%s/out/load/%s.stock' % (d, pid)).read()) if os.path.exists('%s/out/load/%s.stock' % (d, pid)) else {}
    pp = kv(open('%s/out/load/%s.pipe' % (d, pid)).read()) if os.path.exists('%s/out/load/%s.pipe' % (d, pid)) else {}
    off = kv(open('%s/out/load/%s.off' % (d, pid)).read()) if os.path.exists('%s/out/load/%s.off' % (d, pid)) else {}
    row.update(
        stock_ok=st.get('verdict') == 'OK', stock=num(st.get('processed')), stock_err=st.get('err'),
        stock_xlated=st.get('xlated'), stock_xhash=st.get('xlated_hash'), stock_jited=st.get('jited'), stock_attr=st.get('attr'),
        search_orig=num(summ.get('orig_processed')), search_best=num(summ.get('best_processed')) if summ.get('best_ok') == '1' else None,
        records=num(summ.get('best_records')) or 0, hint_lines=hints, loads=num(summ.get('loads')), wall_ms=num(summ.get('search_wall_ms')),
        cands=num(summ.get('cands')), stopped=summ.get('stopped', summ.get('error', '')), unnamed=num(summ.get('unnamed')),
        pipe_ok=pp.get('verdict') == 'OK', pipe=num(pp.get('processed')), pipe_err=pp.get('err'), pipe_applied=num(pp.get('applied')),
        pipe_placed=num(pp.get('placed')), pipe_sent=num(pp.get('sent')), pipe_loads=num(pp.get('loads')), pipe_hinted=num(pp.get('hinted')),
        pipe_dropped=num(pp.get('dropped')), pipe_xlated=pp.get('xlated'), pipe_xhash=pp.get('xlated_hash'), pipe_jited=pp.get('jited'),
        off_ok=off.get('verdict') == 'OK', off=num(off.get('processed')), off_attr=off.get('attr'))
    row['status'] = 'ok'
    out.append(row)


def cls(r):
    """pipeline result class against stock"""
    if r.get('status') != 'ok':
        return 'not run'
    if not r['stock_ok']:
        return 'repaired' if r['pipe_ok'] else 'rejected'
    if r['pipe_ok'] and r['pipe'] is not None and r['stock'] and r['pipe'] <= 0.98 * r['stock']:
        return 'improved'
    return 'unchanged' if r['pipe_ok'] else 'LOST'


def vs_exp(r):
    p = r.get('pipe') if r.get('pipe_ok') else None
    e = r.get('exp_best')
    if p is None and e is None:
        return 'neither'
    if p is None:
        return 'worse (no result)'
    if e is None:
        return 'better (earlier none)'
    if p > e * 1.02:
        return 'worse'
    if p < e * 0.98:
        return 'better'
    return 'tie'


for r in out:
    r['class'] = cls(r)
    r['vs_exp'] = vs_exp(r)
cols = ['set', 'id', 'prog', 'stock_ok', 'stock', 'exp_stock', 'exp_best', 'exp_rewrite', 'search_orig', 'search_best', 'records', 'cands', 'loads',
        'wall_ms', 'stopped', 'pipe_ok', 'pipe', 'pipe_applied', 'pipe_placed', 'pipe_sent', 'pipe_loads', 'pipe_hinted', 'pipe_dropped',
        'class', 'vs_exp', 'stock_xlated', 'pipe_xlated', 'stock_xhash', 'pipe_xhash', 'stock_jited', 'pipe_jited', 'off', 'stock_attr', 'off_attr']
with open(prefix + '.tsv', 'w') as f:
    f.write('\t'.join(cols) + '\n')
    for r in out:
        f.write('\t'.join('' if r.get(c) is None else str(r.get(c)) for c in cols) + '\n')


def rng(v):
    v = [x for x in v if x is not None]
    if not v:
        return '-'
    return '%s (%s - %s)' % (f'{int(statistics.median(v)):,}', f'{min(v):,}', f'{max(v):,}')


NAMES = [('tx_rel_rejected', 'tracexec release, rejected (7 cells x 4)'), ('tx_dbg_repaired', 'tracexec debug, rejected, ePass compiles (3 x 4)'),
         ('tx_dbg_nocompile_rej', 'tracexec debug, rejected, ePass cannot compile (4 x 4)'), ('tx_rel_near_limit', 'tracexec release near the limit (8)'),
         ('bcf100u', 'BCF, 32 distinct bytecodes'), ('iter4', 'the four iterator selftests'), ('cxu', 'complexity rejections, 25 distinct'),
         ('tx_rel_loads', 'tracexec release, load at 775k-783k (24)'), ('tx_dbg_nocompile_load', 'tracexec debug, load at 793k-959k, ePass cannot compile (32)'),
         ('ref100', 'reference set top 100'), ('ref100sp', 'reference programs with subprograms (47; the four iterator selftests are in table A)'), ('ref100np', 'reference programs with callbacks (7)')]
md = ['# Table A: records from the pipeline (search -> object section -> libbpf -> kernel), against the earlier measurement', '',
      'Kernel: Linux 6.12.120 with the hint channel (`linux-6.12-epass`), disposable QEMU, policy `mode=optin`, no ePass request. '
      'Counts are processed instructions; REJECT = the verifier rejects. "earlier" = the best record set per program of an earlier '
      'measurement (the rewrite search\'s sites translated to records, and a greedy search over records driven outside the repository; '
      'test loader, the hint prototype kernel of `../hints/kernel/hints.patch`; reference/earlier.tsv). "pipeline" = `epass-tune --records -b 400 -s 240` '
      'on the object (records of the object\'s other programs of the set already in its section), the object with the section loaded by `hpload` '
      '(plain `bpf_object__open_file` + `bpf_object__load` with the repository\'s libbpf). Improved = at least 2 % below stock.', '',
      '| set | programs | stock rejected | stock median (range) | earlier: repaired / improved | earlier median (range) | pipeline: repaired / improved | pipeline median (range) | pipeline vs earlier better / tie / worse | records median (range) | search loads median (range) | search wall s median (range) |',
      '|---|---|---|---|---|---|---|---|---|---|---|---|']
for key, label in NAMES:
    rs = [r for r in out if r['set'] == key]
    if not rs:
        continue
    rej = [r for r in rs if r.get('status') == 'ok' and not r['stock_ok']]
    acc = [r for r in rs if r.get('status') == 'ok' and r['stock_ok']]

    def rep_imp(val, ok):
        a = sum(1 for r in rej if ok(r))
        b = sum(1 for r in acc if ok(r) and val(r) is not None and val(r) <= 0.98 * r['stock'])
        return ('%d of %d repaired' % (a, len(rej)) if rej else '') + ('; ' if rej and acc else '') + ('%d of %d improved' % (b, len(acc)) if acc else '')
    e_ok = lambda r: r.get('exp_best') is not None
    p_ok = lambda r: r.get('pipe_ok')
    vs = [r['vs_exp'] for r in rs]
    md.append('| %s | %d | %d | %s | %s | %s | %s | %s | %d / %d / %d | %s | %s | %s |' % (
        label, len(rs), len(rej), rng([r['stock'] for r in acc]), rep_imp(lambda r: r['exp_best'], e_ok),
        rng([r['exp_best'] for r in rs]), rep_imp(lambda r: r['pipe'], p_ok), rng([r['pipe'] for r in rs if r.get('pipe_ok')]),
        sum(v.startswith('better') for v in vs), vs.count('tie'), sum(v.startswith('worse') for v in vs),
        rng([r['records'] for r in rs if r.get('pipe_ok') and r.get('records')]), rng([r.get('loads') for r in rs]),
        rng([round(r['wall_ms'] / 1000) for r in rs if r.get('wall_ms') is not None])))
md += ['', '## Rows where the pipeline is worse than the earlier measurement (beyond 2 %)', '',
       '| set | program | stock | earlier | pipeline | records | loads | stopped |', '|---|---|---|---|---|---|---|---|']
for r in out:
    if r['vs_exp'].startswith('worse'):
        md.append('| %s | %s %s | %s | %s | %s | %s | %s | %s |' % (r['set'], r['id'], r['prog'], r['stock'] if r.get('stock_ok') else 'REJECT',
                  r['exp_best'], r['pipe'] if r.get('pipe_ok') else 'REJECT', r.get('records'), r.get('loads'), r.get('stopped')))
open(prefix + '.md', 'w').write('\n'.join(md) + '\n')
print('\n'.join(md))
