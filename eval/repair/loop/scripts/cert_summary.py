#!/usr/bin/env python3
"""cert_summary.py: certificate table for the multi-function guard repairs (raw/cert/*.jsonl). pair_ok / masked as certify/scripts/cert_report.py."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


EVAL_ROOT = env("EVAL_ROOT")
LOOP_WORK = _os.path.join(env("EVAL_RAW"), "repair", "loop")
_os.makedirs(LOOP_WORK, exist_ok=True)
_os.chdir(LOOP_WORK)       # the scripts use the relative directories stage/ raw/ work/ results/ below this directory
OBJROOT = env("EVAL_OBJS")

import json, struct
def insns(h):
    b = bytes.fromhex(h); out = []
    for i in range(0, len(b), 8):
        code, rg, off, imm = struct.unpack('<BBhi', b[i:i + 8]); out.append((code, rg, off, imm))
    return out
def target(x, i):
    c, rg, off, imm = x
    if c == 0x06: return i + 1 + imm            # gotol
    if (c & 7) in (5, 6) and (c & 0xf0) not in (0x80, 0x90): return i + 1 + off
    if c == 0x85 and (rg >> 4) == 1: return i + 1 + imm   # pseudo call (as certify/scripts/cert_report.py)
    return None
def poison_idx(p):
    z = set()
    for i in range(len(p) - 1):
        a, b = p[i], p[i + 1]
        if a[0] == 0xb7 and a[3] == 0 and b[0] == 0x79 and (b[1] >> 4) == (a[1] & 0xf) and b[2] == 0: z |= {i, i + 1}
    return z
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
    b = bytearray(bytes.fromhex(h)); i = 0
    while i < len(b):
        code, rg = b[i], b[i + 1]; src = rg >> 4
        if code == 0x18:
            if src in (1, 2, 3, 4, 5): b[i + 4:i + 8] = b'\0\0\0\0'
            i += 16; continue
        if code == 0x85 and src == 2: b[i + 4:i + 8] = b'\0\0\0\0'
        i += 8
    return bytes(b)
def app(d):
    l = next((x for x in d['out'] if x.startswith('APPLY')), '')
    return dict(kv.split('=', 1) for kv in l.split('\t')[1:] if '=' in kv)
def fail(d):
    return next((x.split('msg=')[-1] for x in d['out'] if x.startswith('FAIL')), '')
def runs(d):
    return [l.split('\t')[1:] for l in d['out'] if l.startswith('RUN\t')]
old = {(r['path'], r['prog']): r for r in map(json.loads, open('raw/cert/cert_old_multi.jsonl'))}
orc = {(r['path'], r['prog']): r for r in map(json.loads, open('raw/cert/cert_or_sc_after.jsonl'))}
orb = {(r['path'], r['prog']): r for r in map(json.loads, open('raw/cert/cert_or_sc_before.jsonl'))}
bp = {k: {(r['path'], r['prog']): r for r in map(json.loads, open(f'raw/cert/bp_sc_{k}.jsonl'))} for k in ('612', '728')}
print('| object (config) : program | directive (after the fix) | 7.2.8 accepts original | benign loads 6.12.120 | 6.12.120 rejects poisoned | **certified** (7.2.8 accepts poisoned) | headroom K | ctl (i) rejected | ctl (ii) rejected | poison = benign + pair | benign bytes equal 7.2.8 / 6.12 | orig fp_exact equal | test runs 6.12 (ret) |')
print('|---|---|---|---|---|---|---|---|---|---|---|---|---|')
rows = []
for k, o in old.items():
    path, prog = k
    cfg = path.split('/')[2] if path.startswith('objs/Q/') else 'D ' + path.split('/')[3]
    obj = path.split('/')[-1]
    ben, poi = app(o['benign']), app(o['poison'])
    rawo = app(o['raw'])
    if k in orc:
        c = orc[k]; ro = app(c['raw']); cp = app(c['poison'])
        acc = 'yes' if ro.get('loaded') == '1' else 'no'
        cert = '**yes**' if cp.get('loaded') == '1' else '**NO**'
        K = c.get('slack', '-')
        ci = 'yes' if app(c['ctl_i']).get('loaded') == '0' else 'NO'
        cii = ('yes' if app(c['ctl_ii']).get('loaded') == '0' else 'NO') if 'ctl_ii' in c else 'n/a'
        b6, b7 = bp['612'][k], bp['728'][k]
        pr = 'yes' if pair_ok(b7['epass-load.benign']['bytes'], b7['epass-load.poison']['bytes']) and pair_ok(b6['epass-load.benign']['bytes'], b6['epass-load.poison']['bytes']) else 'NO'
        be = 'yes' if masked(b7['epass-load.benign']['bytes']) == masked(b6['epass-load.benign']['bytes']) and masked(b7['epass-load.poison']['bytes']) == masked(b6['epass-load.poison']['bytes']) else 'NO'
        fe = 'yes' if ro.get('fp_exact') == rawo.get('fp_exact') else 'NO'
    else:
        acc = 'no (%s)' % fail(o['raw'])[:0] if False else 'no'
        cert, K, ci, cii, pr, be, fe = 'no oracle', '-', '-', '-', '-', '-', '-'
    rr = ','.join(r[1] for r in runs(o['benign']))
    print(f"| {cfg} {obj} : {prog} | `{o['popt']}` | {acc} | {'yes' if ben.get('loaded')=='1' else 'NO'} | {'yes' if poi.get('loaded')=='0' else 'NO'} | {cert} | {K} | {ci} | {cii} | {pr} | {be} | {fe} | {rr} |")
print()
print('Control: the tree before the fix, same directive strings, on 7.2.8:')
for k, c in orb.items():
    print(f"* {k[0].split('/')[-2]} {k[1]}: benign loaded={app(c['benign']).get('loaded')} ({app(c['benign']).get('out_insns')} insns), poisoned loaded={app(c['poison']).get('loaded')} processed={app(c['poison']).get('processed')} `{fail(c['poison'])}`")
