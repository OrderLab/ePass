#!/usr/bin/env python3
"""Build results/certificates_rows.csv from the raw guest output.
python3 -I certify/scripts/cert_report.py
Inputs (in $CERTIFY_WORK/results): certlist_<ver>.tsv and certmeta_<ver>.json (mk_certlist.py: every loaded repair of the loop runs,
            with the sets it belongs to and whether the driver reports it as narrowing),
            raw/cert/cert_{or,old}_<ver>.jsonl   (guest/cert.py on the analyser and on the old-kernel guest)
            raw/bp/bp_{or,old}_<ver>.jsonl       (benign / poisoned bytes dumped on 7.2.8 and on the old guest, guest/binpair2.py)
One row per repair and kernel. A repair is identified by the fingerprint of the relocated original (fp_exact), the program name and
the directive, so the same program built into two object paths is one repair."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


W = env("CERTIFY_WORK", _os.path.join(env("EVAL_RAW"), "repair", "certify"))     # work directory of the certificate runs
SCRIPTS = _os.path.dirname(_os.path.abspath(__file__))

import json, struct, csv, os
_sys.path.insert(0, SCRIPTS)
from cert_lib import ap, fail, runs, loadj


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


rows = []
for ver in ('6.12', '6.6'):
    meta = json.load(open(f'{W}/results/certmeta_{ver}.json'))
    BP_O, BP_K = {}, {}
    for src, dst in (('or', BP_O), ('old', BP_K)):
        for l in open(f'{W}/results/raw/bp/bp_{src}_{ver}.jsonl'):
            r = json.loads(l); dst[(r['path'], r['prog'], r['popt'])] = r
    O = loadj(f'{W}/results/raw/cert/cert_or_{ver}.jsonl'); K = loadj(f'{W}/results/raw/cert/cert_old_{ver}.jsonl')
    for k, o in O.items():
        old = K[k]; path, prog, popt = k; m = meta['|'.join(k)]
        check = 'clamp(' in popt or 'loop_counter' in popt
        kinds = sorted({it.split(':')[0] for it in popt.split('clamp(')[1].split(')')[0].split(';')}) if 'clamp(' in popt else []
        if 'loop_counter' in popt: kinds.append('loop_counter')
        bo, bk = BP_O.get(k), BP_K.get(k)
        pair = pair_ok(bo['epass-load.benign']['bytes'], bo['epass-load.poison']['bytes']) if (bo and check) else None
        ben_same = None
        if bo and bk and bo['epass-load.benign']['bytes'] and bk['epass-load.benign']['bytes']:
            ben_same = masked(bo['epass-load.benign']['bytes']) == masked(bk['epass-load.benign']['bytes'])
        raw_or = ap(o['raw']).get('loaded') == '1'
        cert = ap(o['poison']).get('loaded') == '1'
        rows.append(dict(ver=ver, sets='+'.join(m['sets']), path=path, prog=prog, popt=popt, fp=ap(o['raw']).get('fp_exact'),
            check=check, narrowed=bool(m['narrowed'] and check), kinds='+'.join(kinds),
            raw_or=raw_or, cert=cert, verdict=('certified' if cert else 'refused' if raw_or else 'no analyser'),
            poison_msg=(fail(o['poison']).split('msg=')[-1] if not cert else ''),
            same=ap(o['raw']).get('fp_exact') == ap(old['raw']).get('fp_exact'),
            ben_or=ap(o['benign']).get('loaded'), ben_old=ap(old['benign']).get('loaded'), poi_old=ap(old['poison']).get('loaded'),
            poi_old_msg=(fail(old['poison']).split('msg=')[-1] if ap(old['poison']).get('loaded') != '1' else ''),
            ctl_i=ap(o.get('ctl_i', {'out': []})).get('loaded'), ctl_ii=ap(o.get('ctl_ii', {'out': []})).get('loaded'), slack=o.get('slack'),
            pair_ok=pair, ben_bytes_same=ben_same, diff=diff_status(o, old),
            proc_raw=ap(o['raw']).get('processed'), proc_ben=ap(o['benign']).get('processed'), proc_poi=ap(o['poison']).get('processed')))
with open(f'{W}/results/certificates_rows.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
for ver in ('6.12', '6.6'):
    d = {}
    for r in rows:
        if r['ver'] == ver: d.setdefault((r['fp'], r['prog'], r['popt']), r)
    for kind in ('guard', 'narrowing', 'no check'):
        D = [r for r in d.values() if (kind == 'no check' and not r['check']) or (kind == 'guard' and r['check'] and not r['narrowed']) or (kind == 'narrowing' and r['narrowed'])]
        c = {v: sum(1 for r in D if r['verdict'] == v) for v in ('certified', 'refused', 'no analyser')} if kind != 'no check' else {}
        print(ver, kind, 'distinct repairs', len(D), c)
