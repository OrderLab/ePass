#!/usr/bin/env python3
"""Tables of the data-structure benchmark on Linux 6.12.120, optionally next to an earlier run on 7.2.8.

usage: python3 -I make-tables.py outdir
Reads $DS_RESULTS/bpf_r*.jsonl + $DS_RESULTS/kmod_r*.jsonl + $DS_RESULTS/round_r*.load (the 6.12 rounds, made by run-all.sh;
default $EVAL_RAW/datastructures) and, if DS_RESULTS_728 is set, $DS_RESULTS_728/{bpf,kmod}_r*.jsonl (rounds of the same benchmark
on 7.2.8). Without DS_RESULTS_728 every 7.2.8 cell of the output is '-'.
Every number in the tables is a median over all reps of all rounds; 'round medians' are the medians of one round (21 reps).
"""
import sys, json, glob, os, re, statistics as st, collections

def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


RES = os.environ.get('DS_RESULTS') or env('EVAL_RAW') + '/datastructures'
RES728 = os.environ.get('DS_RESULTS_728') or '/nonexistent-no-7.2.8-results'
OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)


def rno(p):
    return int(re.search(r'_r(\d+)\.jsonl$', p).group(1))


def load(bpf_glob, kmod_glob):
    """-> rows[(op,v)] = [nsop...]; byr[(op,v,round)] = [nsop...]; safety[(v,test)] = set((retval,sum,aux)); extra info"""
    rows = collections.defaultdict(list)
    byr = collections.defaultdict(list)
    safety = collections.defaultdict(list)
    unit = {}
    chk = collections.defaultdict(set)
    errs = collections.Counter()
    steal = foreign = tot = 0
    rounds = set()
    for g in (bpf_glob, kmod_glob):
        for p in sorted(glob.glob(g), key=rno):
            r_id = rno(p)
            rounds.add(r_id)
            for l in open(p):
                if not l.startswith('{'):
                    continue
                r = json.loads(l)
                if r['kind'] == 'res' and 'nsop' in r and r['ns'] != 0:
                    rows[(r['op'], r['v'])].append(r['nsop'])
                    byr[(r['op'], r['v'], r_id)].append(r['nsop'])
                    unit[r['op']] = r['unit']
                    tot += 1
                    steal += r.get('steal', 0) > 0
                    foreign += r.get('foreign_ms', 0) >= 20
                    if r['err'] and r['op'] not in ('alloc_fresh',):
                        errs[(r['v'], r['op'])] += 1
                    if r['op'] in ('list_find', 'bst_find', 'ht_find', 'listS_find'):
                        chk[r['op']].add((r['v'], r['sum'], r['aux']))
                elif r['kind'] == 'safety':
                    rv = r['retval'] if r['retval'] < 2 ** 31 else r['retval'] - 2 ** 32
                    safety[(r['v'], r['test'])].append((rv, r['sum'], r['aux']))
    return dict(rows=rows, byr=byr, safety=safety, unit=unit, chk=chk, errs=errs, steal=steal, foreign=foreign, tot=tot,
                rounds=sorted(rounds))


N612 = load(f'{RES}/bpf_r*.jsonl', f'{RES}/kmod_r*.jsonl')
E728 = load(f'{RES728}/bpf_r*.jsonl', f'{RES728}/kmod_r*.jsonl')

med = st.median


def cv(x):
    return 100 * st.pstdev(x) / med(x) if len(x) > 1 and med(x) else 0.0


def rmed(D, o, v):
    return [med(D['byr'][(o, v, r)]) for r in D['rounds'] if D['byr'].get((o, v, r))]


def spread(D, o, v):
    """(max - min) of the per-round medians relative to the overall median: the run-to-run noise of this cell"""
    m = rmed(D, o, v)
    if len(m) < 2:
        return 0.0
    return (max(m) - min(m)) / med(D['rows'][(o, v)])


def fmt(x):
    return f'{x:.2f}' if x < 1000 else f'{x:.0f}'


CORE = ['alloc_fresh', 'free', 'alloc_reuse', 'alloc_free_pair', 'list_ins', 'list_find', 'list_del', 'listS_ins',
        'listS_find', 'listS_del', 'bst_ins', 'bst_find', 'bst_del', 'ht_ins', 'ht_find', 'ht_del', 'bst_first', 'bst_delmin']
OPS = ['alloc_free_pair', 'list_ins', 'list_find', 'list_del', 'listS_find', 'bst_ins', 'bst_find', 'bst_del', 'ht_ins',
       'ht_find', 'ht_del']
V1 = ['Kf', 'Ks', 'A', 'Ap', 'B', 'Bn', 'C', 'Cc', 'D', 'De', 'Ad', 'Ade', 'N', 'Bch', 'Ach']
NAMES = {'Kf': 'kmod free-list', 'Ks': 'kmod kmem_cache', 'A': 'arena', 'Ap': 'arena prealloc', 'B': 'heap direct',
         'Bn': 'heap no-CSE', 'C': 'lookup inlined', 'Cc': 'lookup call', 'D': 'heap+checks', 'De': 'heap+checks elided',
         'Ad': 'arena+checks', 'Ade': 'arena+checks elided', 'N': 'native', 'Bch': 'heap, 1 can_loop/64 nodes',
         'Ach': 'arena, 1 can_loop/64 nodes'}
R = N612['rows']


def have(D, o, v):
    return bool(D['rows'].get((o, v)))


# ---------------------------------------------------------------- t1 main (6.12)
with open(f'{OUT}/t1_main.md', 'w') as f:
    f.write(f'Linux 6.12.120, median ns (min) over {len(N612["rounds"])} rounds x 21 reps = {len(N612["rounds"]) * 21} samples per cell\n\n')
    f.write('| op [ns] | ' + ' | '.join(V1) + ' |\n|---|' + '---|' * len(V1) + '\n')
    for o in CORE:
        cs = []
        for v in V1:
            x = R.get((o, v))
            cs.append('-' if not x else f'{fmt(med(x))} ({fmt(min(x))})')
        if any(c != '-' for c in cs):
            f.write(f'| {o} | ' + ' | '.join(cs) + ' |\n')
# ---------------------------------------------------------------- t2 CV (pooled) and CV of round medians
with open(f'{OUT}/t2_cv.md', 'w') as f:
    f.write('Linux 6.12.120. First number: coefficient of variation (stdev/median) of all samples pooled; second: spread of the '
            'per-round medians, (max-min)/median, in %.\n\n')
    f.write('| op | ' + ' | '.join(V1) + ' |\n|---|' + '---|' * len(V1) + '\n')
    for o in CORE:
        cs = []
        for v in V1:
            x = R.get((o, v))
            cs.append('-' if not x else f'{cv(x):.0f}% / {100 * spread(N612, o, v):.0f}%')
        if any(c != '-' for c in cs):
            f.write(f'| {o} | ' + ' | '.join(cs) + ' |\n')


# ---------------------------------------------------------------- t3-t5 ratios
def ratio_table(base, fname, vs, ops, D=N612, title='Linux 6.12.120'):
    with open(f'{OUT}/{fname}', 'w') as f:
        f.write(f'{title}: ratio of medians to {base} (>1 = slower than {base})\n\n| op | ' + ' | '.join(vs) + ' |\n|---|' + '---|' * len(vs) + '\n')
        for o in ops:
            b = D['rows'].get((o, base))
            if not b:
                continue
            cs = []
            for v in vs:
                x = D['rows'].get((o, v))
                cs.append('-' if not x else f'{med(x) / med(b):.2f}')
            f.write(f'| {o} | ' + ' | '.join(cs) + ' |\n')


ratio_table('A', 't3_ratio_A.md', ['Kf', 'Ap', 'B', 'Bn', 'C', 'Cc', 'D', 'De', 'Ad', 'N', 'Bch', 'Ach'], OPS)
ratio_table('B', 't4_ratio_B.md', ['Kf', 'A', 'Ap', 'Bn', 'C', 'Cc', 'D', 'De', 'Ad', 'Ade', 'N'], OPS)
ratio_table('Ap', 't5_ratio_Ap.md', ['Kf', 'B', 'Bn', 'C', 'Cc', 'D', 'De', 'Ad', 'Ade'], OPS)
ratio_table('A', 't3b_ratio_A_728.md', ['Kf', 'Ap', 'B', 'Bn', 'C', 'Cc', 'D', 'De', 'Ad', 'N'], OPS, E728, 'Linux 7.2.8')
ratio_table('B', 't4b_ratio_B_728.md', ['Kf', 'A', 'Ap', 'Bn', 'C', 'Cc', 'D', 'De', 'Ad', 'Ade', 'N'], OPS, E728, 'Linux 7.2.8')

# ---------------------------------------------------------------- t6 per-round medians + load
loads = {}
for p in sorted(glob.glob(f'{RES}/round_r*.load'), key=lambda p: int(re.search(r'round_r(\d+)', p).group(1))):
    r_id = int(re.search(r'round_r(\d+)', p).group(1))
    d = {}
    for l in open(p):
        m = re.match(r'(host-load-before|host-load-after|guest-load-before|guest-load-after): ([\d.]+) ([\d.]+) ([\d.]+)', l)
        if m:
            d[m.group(1)] = float(m.group(2))
        m = re.match(r'host-load-before: .* (\d\d:\d\d:\d\d)$', l)
        if m:
            d['t'] = m.group(1)
    loads[r_id] = d
with open(f'{OUT}/t6_rounds.md', 'w') as f:
    rs = N612['rounds']
    f.write('Linux 6.12.120, per-round medians (ns) and the host 1-minute load average before/after each round (host has 16 cores, shared)\n\n')
    f.write('| round | start | host load before | host load after | guest load before |\n|---|---|---|---|---|\n')
    for r in rs:
        d = loads.get(r, {})
        f.write(f'| r{r} | {d.get("t", "-")} | {d.get("host-load-before", "-")} | {d.get("host-load-after", "-")} | {d.get("guest-load-before", "-")} |\n')
    f.write('\n| op | variant | ' + ' | '.join(f'r{r}' for r in rs) + ' | spread (max-min)/median |\n|---|---|' + '---|' * (len(rs) + 1) + '\n')
    for o in ['alloc_free_pair', 'list_ins', 'list_find', 'listS_find', 'bst_find', 'ht_find']:
        for v in ['Kf', 'A', 'Ap', 'B', 'C', 'Cc', 'D', 'N']:
            if not have(N612, o, v):
                continue
            cs = [fmt(med(N612['byr'][(o, v, r)])) if N612['byr'].get((o, v, r)) else '-' for r in rs]
            f.write(f'| {o} | {v} | ' + ' | '.join(cs) + f' | {100 * spread(N612, o, v):.0f}% |\n')


# ---------------------------------------------------------------- t3c: within-round ratios (common-mode noise cancels)
def rr(D, o, v, base):
    out = []
    for r in D['rounds']:
        a, b = D['byr'].get((o, v, r)), D['byr'].get((o, base, r))
        if a and b:
            out.append(med(a) / med(b))
    return out


with open(f'{OUT}/t3c_ratio_within_round.md', 'w') as f:
    f.write('Ratio to a base backend computed INSIDE each round (round median / round median of the base), then median over rounds [min..max over rounds].\n'
            'Round-to-round movement of the host load is common to all backends of one round, so these ratios are far steadier than the absolute ns.\n\n')
    for base, vs in (('A', ['Ap', 'B', 'C', 'Cc', 'D', 'De', 'Ad', 'Kf']), ('B', ['A', 'Ap', 'C', 'Cc', 'D', 'De', 'Ad', 'Kf'])):
        for D, name in ((N612, '6.12.120, %d rounds' % len(N612['rounds'])), (E728, '7.2.8, %d rounds' % len(E728['rounds']))):
            f.write(f'**base {base}, {name}**\n\n| op | ' + ' | '.join(vs) + ' |\n|---|' + '---|' * len(vs) + '\n')
            for o in OPS:
                cs = []
                for v in vs:
                    x = rr(D, o, v, base)
                    cs.append('-' if not x else f'{med(x):.2f} [{min(x):.2f}..{max(x):.2f}]')
                f.write(f'| {o} | ' + ' | '.join(cs) + ' |\n')
            f.write('\n')


# ---------------------------------------------------------------- t9b: relative costs 6.12 vs 7.2.8 using within-round ratios; '*' = the per-round ranges do not overlap
with open(f'{OUT}/t9b_ratio_diffs.md', 'w') as f:
    f.write('Relative cost of each backend (ratio to a base, computed inside each round, median over rounds) on 6.12 and on 7.2.8.  Cell: `6.12 [min..max] vs 7.2.8 [min..max]`; '
            '`*` = the two [min..max] round ranges do not overlap, i.e. the kernels differ by more than the round-to-round spread of either.\n\n')
    stars = []
    for base, vs in (('A', ['Ap', 'B', 'C', 'Cc', 'D', 'De', 'Ad', 'Kf']), ('B', ['A', 'C', 'Cc', 'D', 'De', 'Ad', 'Kf'])):
        f.write(f'**base {base}**\n\n| op | ' + ' | '.join(vs) + ' |\n|---|' + '---|' * len(vs) + '\n')
        for o in OPS:
            cs = []
            for v in vs:
                a, b = rr(N612, o, v, base), rr(E728, o, v, base)
                if not a or not b:
                    cs.append('-')
                    continue
                star = '*' if (max(a) < min(b) or max(b) < min(a)) else ''
                if star:
                    stars.append((base, o, v, med(a), med(b)))
                cs.append(f'{med(a):.2f} [{min(a):.2f}..{max(a):.2f}] vs {med(b):.2f} [{min(b):.2f}..{max(b):.2f}]{star}')
            f.write(f'| {o} | ' + ' | '.join(cs) + ' |\n')
        f.write('\n')
    f.write(f'cells with non-overlapping ranges: {len(stars)}\n\n')
    for base, o, v, a, b in stars:
        f.write(f'- {o}: {v}/{base} = {a:.2f} on 6.12 vs {b:.2f} on 7.2.8 ({100 * (a / b - 1):+.0f}%)\n')

# ---------------------------------------------------------------- t7 checks overhead
with open(f'{OUT}/t7_checks.md', 'w') as f:
    for D, name in ((N612, 'Linux 6.12.120'), (E728, 'Linux 7.2.8')):
        f.write(f'{name}: cost of the per-object checks (ratio of medians)\n\n| op | D/B | De/B | Ad/Ap | Ade/Ap | De/D |\n|---|---|---|---|---|---|\n')
        for o in OPS:
            def r(a, b):
                x, y = D['rows'].get((o, a)), D['rows'].get((o, b))
                return '-' if not x or not y else f'{med(x) / med(y):.2f}'
            f.write(f'| {o} | {r("D", "B")} | {r("De", "B")} | {r("Ad", "Ap")} | {r("Ade", "Ap")} | {r("De", "D")} |\n')
        f.write('\n')

# ---------------------------------------------------------------- t9: 6.12 vs 7.2.8, with the noise rule
with open(f'{OUT}/t9_vs728.md', 'w') as f:
    f.write('Median ns per operation: Linux 6.12.120 (this run, %d rounds) vs Linux 7.2.8 (%d rounds).\n' % (len(N612['rounds']), len(E728['rounds'])))
    f.write('Cell = `6.12 / 7.2.8 = ratio`.  `~` marks a cell whose difference is inside the noise: |m612 - m728| <= max(s612, s728), where s = '
            '(max - min of that kernel\'s per-round medians) / its overall median.  Everything else is a difference larger than the observed round-to-round spread.\n\n')
    vs = ['Kf', 'A', 'Ap', 'B', 'Bn', 'C', 'Cc', 'D', 'De', 'Ad', 'Ade', 'N']
    f.write('| op | ' + ' | '.join(vs) + ' |\n|---|' + '---|' * len(vs) + '\n')
    for o in CORE:
        cs = []
        for v in vs:
            if not (have(N612, o, v) and have(E728, o, v)):
                cs.append('-')
                continue
            a, b = med(N612['rows'][(o, v)]), med(E728['rows'][(o, v)])
            s = max(spread(N612, o, v), spread(E728, o, v))
            tag = '~' if abs(a - b) / b <= s else ''
            cs.append(f'{fmt(a)} / {fmt(b)} = {a / b:.2f}{tag}')
        if any(c != '-' for c in cs):
            f.write(f'| {o} | ' + ' | '.join(cs) + ' |\n')
    f.write('\n')
    # same table of only the ratios-to-arena, kernel by kernel
    f.write('Ratio of each backend to the on-demand arena (A), same op: 6.12 / 7.2.8\n\n| op | ' + ' | '.join(['Ap', 'B', 'C', 'Cc', 'D', 'De', 'Ad', 'Kf']) + ' |\n|---|' + '---|' * 8 + '\n')
    for o in OPS:
        cs = []
        for v in ['Ap', 'B', 'C', 'Cc', 'D', 'De', 'Ad', 'Kf']:
            if all(have(D, o, w) for D in (N612, E728) for w in ('A', v)):
                a = med(N612['rows'][(o, v)]) / med(N612['rows'][(o, 'A')])
                b = med(E728['rows'][(o, v)]) / med(E728['rows'][(o, 'A')])
                cs.append(f'{a:.2f} / {b:.2f}')
            else:
                cs.append('-')
        f.write(f'| {o} | ' + ' | '.join(cs) + ' |\n')

# ---------------------------------------------------------------- headline table
with open(f'{OUT}/t0_headline.md', 'w') as f:
    vs = ['Kf', 'A', 'Ap', 'B', 'C', 'Cc', 'D', 'De', 'Ad', 'N']
    f.write('Median ns per operation, 64K keys, 32 B nodes, same ds.h + allocator everywhere.  Each cell: **6.12.120** (7.2.8 from an earlier run).  '
            'CV of the 6.12 samples in the second table.\n\n')
    f.write('| ns | ' + ' | '.join(vs) + ' |\n|---|' + '---|' * len(vs) + '\n')
    for o in ['alloc_free_pair', 'list_ins', 'list_find', 'listS_find', 'bst_find', 'bst_ins', 'ht_find', 'ht_ins']:
        cs = []
        for v in vs:
            a = R.get((o, v))
            b = E728['rows'].get((o, v))
            cs.append('-' if not a else f'**{fmt(med(a))}**' + (f' ({fmt(med(b))})' if b else ''))
        f.write(f'| {o} | ' + ' | '.join(cs) + ' |\n')

# ---------------------------------------------------------------- safety
TESTS = ['uaf_read', 'oob_read_in_heap', 'double_free', 'wild_ptr_read', 'null_read', 'uaf_write_corrupts_freelist', 'oob_read_far']
SV = ['A', 'Ap', 'B', 'Bn', 'C', 'Cc', 'D', 'De', 'Ad', 'Ade']


def outcome(D, v, t):
    s = set(D['safety'].get((v, t), []))
    if not s:
        return '-'
    kinds = set()
    for rv, sm, aux in s:
        if rv == -14:
            kinds.add('TRAP')
        elif t == 'double_free' and sm == 1:
            kinds.add('silent (two live objects alias)')
        elif t == 'uaf_write_corrupts_freelist' and sm == 1:
            kinds.add('silent (allocator returned attacker address)')
        else:
            kinds.add('silent (read %#x)' % aux if t not in ('double_free',) else 'silent')
    return '/'.join(sorted(kinds)) + ('' if len(s) == 1 else ' [varies]')


with open(f'{OUT}/t10_safety.md', 'w') as f:
    f.write('Injected-error outcomes per backend (retval -14 = the backend trapped the access).  Cell: outcome on 6.12.120 and on 7.2.8 (shown once when identical).  `silent` = no check fired, the access/alloc went through (details in the per-test sums); identical in every round of each kernel.\n\n')
    f.write('| test | ' + ' | '.join(SV) + ' |\n|---|' + '---|' * len(SV) + '\n')
    for t in TESTS:
        def short(x):
            return 'TRAP' if x.startswith('TRAP') else ('-' if x == '-' else 'silent')
        def cell(v):
            a, b = short(outcome(N612, v, t)), short(outcome(E728, v, t))
            return a if a == b else f'6.12: {a}, 7.2.8: {b}'
        f.write(f'| {t} | ' + ' | '.join(cell(v) for v in SV) + ' |\n')
    f.write('\ntraps per backend (of 7): ' + ', '.join(
        f'{v} {sum(1 for t in TESTS if outcome(N612, v, t).startswith("TRAP"))} | {sum(1 for t in TESTS if outcome(E728, v, t).startswith("TRAP"))}' for v in SV) + '\n')

# ---------------------------------------------------------------- consistency notes
with open(f'{OUT}/notes.txt', 'w') as f:
    f.write(f'6.12 rounds={N612["rounds"]} samples={N612["tot"]} samples with steal>0: {N612["steal"]}, with foreign cpu time >= 20 ms: {N612["foreign"]}\n')
    f.write(f'6.12 nonzero err counts (excluding alloc_fresh): {dict(N612["errs"])}\n')
    for o, s in N612['chk'].items():
        vals = {(a, b) for (_, a, b) in s}
        f.write(f'6.12 {o}: distinct (sum,aux) across all backends/rounds: {len(vals)}  {sorted(vals)[:3]}  backends: {sorted({v for (v, _, _) in s})}\n')
    f.write(f'7.2.8 rounds={E728["rounds"]} samples={E728["tot"]}\n')
    for o, s in E728['chk'].items():
        vals = {(a, b) for (_, a, b) in s}
        f.write(f'7.2.8 {o}: distinct (sum,aux): {len(vals)}\n')
print('ok; rounds 6.12:', N612['rounds'], '7.2.8:', E728['rounds'])
