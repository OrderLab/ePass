#!/usr/bin/env python3
"""python3 -I certify/scripts/make_cert_md.py : results/certificates_rows.csv (+ raw controls) -> results/cert_tables.md (the generated tables; results/certificates_merged.md quotes them)"""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


# work directory of the certificate runs (raw output in results/raw, generated lists and tables in results/)
W = env("CERTIFY_WORK", _os.path.join(env("EVAL_RAW"), "repair", "certify"))
SCRIPTS = _os.path.dirname(_os.path.abspath(__file__))

import csv, collections, re, json
P = W
R = list(csv.DictReader(open(f'{P}/results/certificates_rows.csv')))
b = lambda x: x == 'True'
base = lambda p: re.sub(r'.*/', '', p)
out = []
def counts(ver, s):
    X = [r for r in R if r['ver'] == ver and r['set'] == s]
    G = [r for r in X if b(r['guard'])]; N = [r for r in X if not b(r['guard'])]
    return X, G, N
NAMES = {'V': "version-induced corpus: real and synthetic programs", 'T': "original evaluation programs (`stage_t`)", 'syncookie': 'new guard `test_tcp_custom_syncookie` (clang-21 -Oz)'}
out += ['| kernel | program set | repairs loaded | with a guard | **certified** (poisoned variant accepted by 7.2.8) | not certified | benign loads on the old kernel | old kernel rejects poisoned | poison = benign + poison pair | original byte-identical on both (`fp_exact`) | benign bytes equal (7.2.8 compile vs old-kernel compile) | no guard (benign loads on old kernel) |',
        '|---|---|---|---|---|---|---|---|---|---|---|---|']
tot = {}
for ver, kn in (('6.12', '6.12.120'), ('6.6', '6.6.163')):
    for s in ('V', 'T', 'syncookie'):
        X, G, N = counts(ver, s)
        if not X: continue
        c = sum(b(r['cert']) for r in G)
        tot[ver] = (tot.get(ver, (0, 0))[0] + c, tot.get(ver, (0, 0))[1] + len(G))
        out.append(f"| {kn} | {NAMES[s]} | {len(X)} | {len(G)} | **{c} of {len(G)}** | {len(G) - c} | {sum(r['ben_old'] == '1' for r in G)} of {len(G)} | {sum(r['poi_old'] == '0' for r in G)} of {len(G)} | {sum(b(r['pair_ok']) for r in G)} of {len(G)} | {sum(b(r['same']) for r in G)} of {len(G)} | {sum(b(r['ben_bytes_same']) for r in G)} of {len(G)} | {sum(r['ben_old'] == '1' for r in N)} of {len(N)} |")
for ver, kn in (('6.12', '6.12.120'), ('6.6', '6.6.163')):
    out.append(f"| **{kn} total** | | | **{tot[ver][1]}** | **{tot[ver][0]} of {tot[ver][1]}** | **{tot[ver][1] - tot[ver][0]}** | | | | | | |")
out.append('')
for ver, kn in (('6.12', '6.12.120'), ('6.6', '6.6.163')):
    d = collections.Counter()
    for r in R:
        if r['ver'] == ver: d[re.sub(r'EQUAL \d+/\d+', 'EQUAL', r['diff'])] += 1
    out.append(f"* differential test (original on 7.2.8 vs repaired on 7.2.8 vs repaired on {kn}; 6 inputs, return value and output hash; all repairs incl. no-guard ones): {dict(d)}")
out.append('')
# guard tables per kernel
for ver, kn in (('6.12', '6.12.120'), ('6.6', '6.6.163')):
    out += [f'### Guard repairs on {kn} (oracle 7.2.8), grouped by (object, program, directive)', '', '| set | object : program (x instances) | guard directive (popt) | certified | headroom K | same bytes | poison on old kernel | difftest |', '|---|---|---|---|---|---|---|---|']
    G = [r for r in R if r['ver'] == ver and b(r['guard'])]
    grp = collections.OrderedDict()
    for r in sorted(G, key=lambda r: (r['set'] != 'V', not b(r['cert']), base(r['path']), r['popt'])):
        grp.setdefault((r['set'], base(r['path']), r['prog'], r['popt']), []).append(r)
    for (s, o, p, popt), rs in grp.items():
        r = rs[0]
        bounded = bool(set(r['kinds'].split('+')) & {'ptr', 'size', 'narrow'})
        sl = sorted({x['slack'] for x in rs if x['slack'] != ''})
        out.append(f"| {s} | {o}:{p} (x{len(rs)}) | `{popt}` | {'yes' if all(b(x['cert']) for x in rs) else '**NO**'} | {','.join(sl) if (sl and bounded) else '-'} | {'yes' if all(b(x['same']) for x in rs) else 'no'} | {r['poi_old'] and ('loads' if r['poi_old'] == '1' else 'rejected')} | {r['diff']} |")
    out.append('')
# controls
out += ['### Controls (i) and (ii), per kernel', '', '| kernel | set | bounded guard repairs (ptr/size bounds) | (i) bound forced to 0: poisoned variant rejected by 7.2.8 | (ii) bound tightened by headroom+1: rejected | headroom K (distribution: K -> programs) |', '|---|---|---|---|---|---|']
for ver, kn in (('6.12', '6.12.120'), ('6.6', '6.6.163')):
    for s in ('V', 'T', 'syncookie'):
        X, G, N = counts(ver, s)
        B = [r for r in G if set(r['kinds'].split('+')) & {'ptr', 'size', 'narrow'}]
        if not B: continue
        cert = [r for r in B if b(r['cert'])]
        sl = collections.Counter(r['slack'] for r in cert)
        out.append(f"| {kn} | {s} | {len(B)} | {sum(r['ctl_i'] == '0' for r in B)} of {len(B)} | {(str(sum(r['ctl_ii'] == '0' for r in cert)) + ' of ' + str(len(cert))) if cert else 'n/a (poisoned variant already rejected)'} | {dict(sorted(sl.items(), key=lambda kv: int(kv[0])))} |")
out.append('')
# no-guard list
out += ['### Repairs without a guard in the merged tree', '']
gone = json.load(open(f'{P}/results/x_vs_merged_popt.json')) if _os.path.exists(f'{P}/results/x_vs_merged_popt.json') else {}
out += ['**Guard repairs of the earlier tree that no longer have a guard** (earlier tree: `clamp(const:24:1:0)`; now: default pipeline alone, popt empty):', '', '| kernel | object (config) : program | earlier directive | merged | original accepted by 7.2.8 | benign (merged) loads on 7.2.8 | benign loads on old kernel |', '|---|---|---|---|---|---|---|']
for k, v in gone.items():
    ver, tag, path, prog = k.split('|')
    r = next(x for x in R if x['ver'] == ver and x['path'] == path and x['prog'] == prog)
    out.append(f"| {ver} | {path.replace('stage_c/', '')}:{prog} | `{v[0]}` | pipeline alone | {'yes' if r['raw_or'] == '1' else 'no'} | {'yes' if r['ben_or'] == '1' else 'no'} | {'yes' if r['ben_old'] == '1' else 'no'} |")
out.append('')
open(f'{P}/results/cert_tables.md', 'w').write('\n'.join(out))
print('\n'.join(out[:14]))
