#!/usr/bin/env python3
"""Build results/certificates_rows.csv from the raw guest output.
python3 -I certify/scripts/cert_report.py
Inputs: results/raw/cert/cert_{or,old}_<ver>.jsonl   (version-induced corpus programs, plus the syncookie rows)
        results/raw/t/tcert_{or,old}_<ver>.jsonl     (original evaluation programs)
        results/raw/bp/bp_{or,old}_<ver>.jsonl       (benign / poisoned bytes dumped on 7.2.8 and on the old guest)
Optional: EVAL_CERT_PREV_LISTS = directory with the certificate lists of an earlier tree (certlist_<ver>.tsv, tcert_<ver>.tsv); they are read only
to say which guards of that tree are gone in this one (results/x_vs_merged_popt.json). Without it that file is empty."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


# work directory of the certificate runs (raw output in results/raw, generated lists and tables in results/)
W = env("CERTIFY_WORK", _os.path.join(env("EVAL_RAW"), "repair", "certify"))
SCRIPTS = _os.path.dirname(_os.path.abspath(__file__))

import sys, json, struct, csv, collections, re, os
sys.path.insert(0, SCRIPTS)
from cert_lib import ap, fail, runs, loadj
P = W
XD = _os.environ.get('EVAL_CERT_PREV_LISTS')

def insns(h):
    b = bytes.fromhex(h); return [struct.unpack('<BBhi', b[i:i + 8]) for i in range(0, len(b), 8)]
def poison_idx(ins):
    s = set()
    for i in range(len(ins) - 1):
        if ins[i][0] == 0xb7 and ins[i][1] == 0 and ins[i][3] == 0 and ins[i + 1][0] == 0x79 and ins[i + 1][1] == 0 and ins[i + 1][2] == 0:
            s.add(i); s.add(i + 1)
    return s
def target(ins, i):
    c, rg, off, imm = ins
    if c == 0x06: return i + 1 + imm            # gotol
    if (c & 7) in (5, 6) and (c & 0xf0) not in (0x80, 0x90): return i + 1 + off
    if c == 0x85 and (rg >> 4) == 1: return i + 1 + imm
    return None
def pair_ok(bh, ph):
    if not bh or not ph: return False
    b = insns(bh); p = insns(ph); pz = poison_idx(p)
    if not pz: return False
    keep = [i for i in range(len(p)) if i not in pz]; idx = {o: n for n, o in enumerate(keep)}
    if len(b) != len(keep): return False
    for j, i in enumerate(keep):
        a, c = b[j], p[i]
        if a[0] != c[0] or a[1] != c[1]: return False
        ta, tc = target(a, j), target(c, i)
        if (ta is None) != (tc is None): return False
        if ta is not None:
            while tc in pz: tc += 1
            if idx.get(tc, -1) != ta: return False
        elif a[2] != c[2] or a[3] != c[3]: return False
    return True
def masked(h):
    """benign bytes with map fds / map-value fds / btf ids / kfunc ids masked (so two kernels' relocations can be compared)"""
    b = bytearray(bytes.fromhex(h)); i = 0
    while i < len(b):
        code, rg = b[i], b[i + 1]; src = rg >> 4
        if code == 0x18:
            if src in (1, 2, 3, 4, 5): b[i + 4:i + 8] = b'\0\0\0\0'
            i += 16; continue
        if code == 0x85 and src == 2: b[i + 4:i + 8] = b'\0\0\0\0'
        i += 8
    return bytes(b)
def diff_status(o, old):
    a, b, c = runs(o['raw']), runs(o['benign']), runs(old['benign'])
    extra = [runs(o[k]) for k in ('raw2', 'raw3', 'raw4') if k in o]
    idx = [i for i in range(min(len(a), len(b), len(c))) if int(a[i][1]) >= 0 and int(b[i][1]) >= 0 and int(c[i][1]) >= 0]
    if not idx: return 'not testable'
    det = [i for i in idx if all(i < len(e) and a[i][1:] == e[i][1:] for e in extra)]
    if not det: return 'nondeterministic'
    eq1 = sum(1 for i in det if a[i][1:] == b[i][1:]); eq2 = sum(1 for i in det if a[i][1:] == c[i][1:]); n = len(det)
    return f'EQUAL {n}/{n}' if eq1 == n and eq2 == n else f'MISMATCH (7.2.8 {n - eq1}/{n}, old {n - eq2}/{n})'
def tsv(f):
    return [l.rstrip('\n').split('\t') for l in open(f) if l.strip()]

rows = []
for ver in ('6.12', '6.6'):
    BP_O = {}; BP_K = {}
    for src, dst in (('or', BP_O), ('old', BP_K)):
        for l in open(f'{P}/results/raw/bp/bp_{src}_{ver}.jsonl'):
            r = json.loads(l); dst[(r['path'], r['prog'], r['popt'])] = r
    for setname, fo, fk in (('V', f'cert_or_{ver}.jsonl', f'cert_old_{ver}.jsonl'), ('T', f'tcert_or_{ver}.jsonl', f'tcert_old_{ver}.jsonl')):
        d = 'cert' if setname == 'V' else 't'
        O = loadj(f'{P}/results/raw/{d}/{fo}'); K = loadj(f'{P}/results/raw/{d}/{fk}')
        for k, o in O.items():
            old = K[k]; path, prog, popt = k
            guard = 'clamp(' in popt or 'loop_counter' in popt
            kinds = sorted({it.split(':')[0] for it in popt.split('clamp(')[1].split(')')[0].split(';')}) if 'clamp(' in popt else []
            if 'loop_counter' in popt: kinds.append('loop_counter')
            nset = 'syncookie' if path.startswith('stage_p/') else setname
            bo = BP_O.get(k); bk = BP_K.get(k)
            pair = pair_ok(bo['epass-load.benign']['bytes'], bo['epass-load.poison']['bytes']) if (bo and guard) else None
            ben_same = None
            if bo and bk and bo['epass-load.benign']['bytes'] and bk['epass-load.benign']['bytes']:
                ben_same = masked(bo['epass-load.benign']['bytes']) == masked(bk['epass-load.benign']['bytes'])
            rows.append(dict(ver=ver, set=nset, path=path, prog=prog, popt=popt, guard=guard, kinds='+'.join(kinds),
                cert=ap(o['poison']).get('loaded') == '1', poison_msg=(fail(o['poison']).split('msg=')[-1] if ap(o['poison']).get('loaded') != '1' else ''),
                raw_or=ap(o['raw']).get('loaded'), same=ap(o['raw']).get('fp_exact') == ap(old['raw']).get('fp_exact'),
                ben_or=ap(o['benign']).get('loaded'), ben_old=ap(old['benign']).get('loaded'), poi_old=ap(old['poison']).get('loaded'),
                poi_old_msg=(fail(old['poison']).split('msg=')[-1] if ap(old['poison']).get('loaded') != '1' else ''),
                ctl_i=ap(o.get('ctl_i', {'out': []})).get('loaded'), ctl_ii=ap(o.get('ctl_ii', {'out': []})).get('loaded'), slack=o.get('slack'),
                pair_ok=pair, ben_bytes_same=ben_same, diff=diff_status(o, old),
                proc_raw=ap(o['raw']).get('processed'), proc_ben=ap(o['benign']).get('processed'), proc_poi=ap(o['poison']).get('processed')))
fields = list(rows[0].keys())
with open(f'{P}/results/certificates_rows.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(rows)

# ---- which guards of the earlier tree are gone in this one
gone = {}
for ver in (('6.12', '6.6') if XD else ()):
    for fx, tag in ((f'certlist_{ver}.tsv', 'V'), (f'tcert_{ver}.tsv', 'T')):
        X = {(r[0], r[1]): r[2] for r in tsv(f'{XD}/{fx}')}
        M = {(r['path'], r['prog']): r for r in rows if r['ver'] == ver and r['set'] == tag}
        for k, xp in X.items():
            m = M.get(k)
            xg = 'clamp(' in xp or 'loop_counter' in xp
            if m is None: gone[(ver, tag, k)] = (xp, None, 'absent in merged list')
            elif xp != m['popt']:
                gone[(ver, tag, k)] = (xp, m['popt'], 'popt differs')
json.dump({f'{a}|{b}|{c[0]}|{c[1]}': v for (a, b, c), v in gone.items()}, open(f'{P}/results/x_vs_merged_popt.json', 'w'), indent=1)

out = []
def summarize(ver, sname):
    R = [r for r in rows if r['ver'] == ver and r['set'] == sname]
    G = [r for r in R if r['guard']]; N = [r for r in R if not r['guard']]
    return R, G, N
for ver in ('6.12', '6.6'):
    for sname in ('V', 'T', 'syncookie'):
        R, G, N = summarize(ver, sname)
        if not R: continue
        print(ver, sname, 'repairs', len(R), 'guard', len(G), 'certified', sum(r['cert'] for r in G), 'noguard', len(N), 'noguard_ben_old', sum(r['ben_old'] == '1' for r in N),
              'ben_old', sum(r['ben_old'] == '1' for r in R), 'raw_or', sum(r['raw_or'] == '1' for r in R), 'poi_old_rej', sum(r['poi_old'] == '0' for r in G),
              'pair_ok', sum(1 for r in G if r['pair_ok']), 'same', sum(r['same'] for r in R), 'ben_bytes_same', sum(1 for r in G if r['ben_bytes_same']))
