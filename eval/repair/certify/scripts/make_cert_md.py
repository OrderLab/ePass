#!/usr/bin/env python3
"""python3 -I certify/scripts/make_cert_md.py : results/certificates_rows.csv (cert_report.py) -> results/cert_tables.md
(the generated tables; results/certificates_merged.md quotes them). Rows are repair instances of the loop runs; the program sets
are listed in SETS (a repair can belong to two sets: the original evaluation programs contain the programs of the analyser-checked
list, and the clang-21 -Oz build of the syncookie test is both a compiler-matrix repair and a syncookie repair)."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


W = env("CERTIFY_WORK", _os.path.join(env("EVAL_RAW"), "repair", "certify"))
import csv, collections, re
R = list(csv.DictReader(open(f'{W}/results/certificates_rows.csv')))
b = lambda x: x == 'True'
base = lambda p: re.sub(r'.*/', '', p)
SETS = [('version-induced', ['V', 'V-transfer'], 'version-induced corpus: real and synthetic programs'),
        ('original programs', ['orig'], 'original evaluation programs (36 object files)'),
        ('syncookie', ['syncookie'], 'new guard `test_tcp_custom_syncookie` (clang-21 -Oz)'),
        ('matrix', ['matrix'], 'compiler matrix, loop repairs'),
        ('bpfix', ['bpfix'], 'BPFix cases, loop repairs')]
def rows_of(ver, sets):
    return [r for r in R if r['ver'] == ver and set(r['sets'].split('+')) & set(sets)]
def split(X):
    G = [r for r in X if b(r['check']) and not b(r['narrowed'])]; Nw = [r for r in X if b(r['narrowed'])]; N = [r for r in X if not b(r['check'])]
    return G, Nw, N
out = ['| kernel | program set | repairs loaded | with a guard | **certified** (poisoned variant accepted by 7.2.8) | not certified (analyser accepts the original, refuses the poisoned variant) | not testable (7.2.8 rejects the original) | benign loads on the old kernel | old kernel rejects poisoned | poison = benign + poison pair | original byte-identical on both (`fp_exact`) | benign bytes equal (7.2.8 compile vs old-kernel compile) | narrowing (not a guard) | no check (benign loads on old kernel) |',
       '|---|---|---|---|---|---|---|---|---|---|---|---|---|---|']
for ver, kn in (('6.12', '6.12.120'), ('6.6', '6.6.163')):
    for key, sets, name in SETS:
        X = rows_of(ver, sets)
        if not X: continue
        G, Nw, N = split(X)
        c = sum(r['verdict'] == 'certified' for r in G); rf = sum(r['verdict'] == 'refused' for r in G); na = sum(r['verdict'] == 'no analyser' for r in G)
        out.append(f"| {kn} | {name} | {len(X)} | {len(G)} | **{c} of {len(G)}** | {rf} | {na} | {sum(r['ben_old'] == '1' for r in G)} of {len(G)} | {sum(r['poi_old'] == '0' for r in G)} of {len(G)} | {sum(b(r['pair_ok']) for r in G)} of {len(G)} | {sum(b(r['same']) for r in G)} of {len(G)} | {sum(b(r['ben_bytes_same']) for r in G)} of {len(G)} | {len(Nw)} | {sum(r['ben_old'] == '1' for r in N)} of {len(N)} |")
out.append('')
for ver, kn in (('6.12', '6.12.120'), ('6.6', '6.6.163')):
    d = {}
    for r in R:
        if r['ver'] == ver: d.setdefault((r['fp'], r['prog'], r['popt']), r)
    D = list(d.values()); G = [r for r in D if b(r['check']) and not b(r['narrowed'])]; Nw = [r for r in D if b(r['narrowed'])]
    out.append(f"* {kn}, all sets together, distinct by relocated bytecode and directive: {len(D)} repairs, {len(G)} guards ({sum(r['verdict'] == 'certified' for r in G)} certified, {sum(r['verdict'] == 'refused' for r in G)} refused, {sum(r['verdict'] == 'no analyser' for r in G)} not testable), {len(Nw)} narrowings ({sum(r['verdict'] == 'certified' for r in Nw)} of them accepted by the analyser in the poisoned variant, {sum(r['verdict'] == 'no analyser' for r in Nw)} not testable), {len(D) - len(G) - len(Nw)} without a check.")
out.append('')
for ver, kn in (('6.12', '6.12.120'), ('6.6', '6.6.163')):
    d = collections.Counter()
    for r in R:
        if r['ver'] == ver: d[re.sub(r'EQUAL \d+/\d+', 'EQUAL', r['diff'])] += 1
    out.append(f"* differential test ({kn}: original on 7.2.8 vs repaired on 7.2.8 vs repaired on the old kernel; 6 inputs, return value and output hash; every listed repair, with and without a check, repairs in two sets counted twice): {dict(d)}")
out.append('')
for ver, kn in (('6.12', '6.12.120'), ('6.6', '6.6.163')):
    out += [f'### Guard repairs on {kn} (analyser 7.2.8), grouped by (set, object, program, directive)', '', '| set | object : program (x instances) | guard directive (popt) | certified | headroom K | same bytes | poison on old kernel | difftest |', '|---|---|---|---|---|---|---|---|']
    G = []
    for key, sets, name in SETS:
        for r in rows_of(ver, sets):
            if b(r['check']) and not b(r['narrowed']): G.append((key, r))
    grp = collections.OrderedDict()
    for key, r in sorted(G, key=lambda t: (SETS.index(next(s for s in SETS if s[0] == t[0])), t[1]['verdict'] != 'certified', base(t[1]['path']), t[1]['popt'])):
        grp.setdefault((key, base(r['path']), r['prog'], r['popt']), []).append(r)
    for (s, o, p, popt), rs in grp.items():
        r = rs[0]
        bounded = bool(set(r['kinds'].split('+')) & {'ptr', 'size', 'narrow'})
        sl = sorted({x['slack'] for x in rs if x['slack'] != ''}, key=int)
        cert = 'yes' if all(x['verdict'] == 'certified' for x in rs) else ('**NO**' if any(x['verdict'] == 'refused' for x in rs) else 'not testable')
        out.append(f"| {s} | {o}:{p} (x{len(rs)}) | `{popt}` | {cert} | {','.join(sl) if (sl and bounded) else '-'} | {'yes' if all(b(x['same']) for x in rs) else 'no'} | {r['poi_old'] and ('loads' if r['poi_old'] == '1' else 'rejected')} | {r['diff']} |")
    out.append('')
out += ['### Narrowing repairs (the driver reports a check that can cut valid executions; not a guard)', '', '| kernel | set | object : program | directive | analyser accepts the original | poisoned variant accepted by 7.2.8 |', '|---|---|---|---|---|---|']
for ver, kn in (('6.12', '6.12.120'), ('6.6', '6.6.163')):
    for key, sets, name in SETS:
        for r in rows_of(ver, sets):
            if b(r['narrowed']): out.append(f"| {kn} | {key} | {base(r['path'])}:{r['prog']} | `{r['popt'][:110]}` | {'yes' if b(r['raw_or']) else 'no'} | {'yes' if b(r['cert']) else 'no'} |")
out.append('')
out += ['### Controls (i) and (ii), per kernel (over the certified guard repairs with a bound)', '', '| kernel | set | bounded guard repairs (ptr/size bounds) | certified | (i) bound forced to 0: poisoned variant rejected by 7.2.8 | (ii) bound tightened by headroom+1: rejected | headroom K (distribution: K -> programs) |', '|---|---|---|---|---|---|---|']
for ver, kn in (('6.12', '6.12.120'), ('6.6', '6.6.163')):
    for key, sets, name in SETS:
        X = rows_of(ver, sets); G = [r for r in X if b(r['check']) and not b(r['narrowed'])]
        B = [r for r in G if set(r['kinds'].split('+')) & {'ptr', 'size', 'narrow'}]
        if not B: continue
        cert = [r for r in B if r['verdict'] == 'certified']
        sl = collections.Counter(r['slack'] for r in cert)
        out.append(f"| {kn} | {key} | {len(B)} | {len(cert)} | {sum(r['ctl_i'] == '0' for r in cert)} of {len(cert)} | {sum(r['ctl_ii'] == '0' for r in cert)} of {len(cert)} | {dict(sorted(sl.items(), key=lambda kv: int(kv[0])))} |")
out.append('')
open(f'{W}/results/cert_tables.md', 'w').write('\n'.join(out))
print('\n'.join(out[:20]))
