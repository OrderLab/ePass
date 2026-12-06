#!/usr/bin/env python3
"""analyze.py RAWDIR OUT.jsonl [ID-REGEX]

For every job of a before/after run (raw/<name>/{before,after,raw}/ID.*):
  * loop result of the tree before the fix and of the fixed tree (TSV line: status, popt, final length), plus the
    escalations the fixed driver made because a directive named no instruction (stderr line `names no instruction`);
  * number of functions of the relocated original (`raw/ID.orig.bin`, starts = 0 + pseudo-call / BPF_PSEUDO_FUNC targets,
    as `drive::subprog_starts`);
  * for a program with more than one function whose loop result (before or after) has `clamp`/`remat` directives:
    host compiles ($EPASS_TOOL_BEFORE / $EPASS_TOOL = the same `driver::run` as epass-load's loop; checked byte-identical to the
    guest's loop output) of the whole popt and of every directive item alone, with gopt `poison` so that every trap
    block starts with `rX = 0; rY = *(u64 *)(rX +0)`. Reported per output function: guard edges (conditional jumps into a
    trap block, or falling through into it) and whether the function's code differs from the compile without directives
    (pc-relative call / function-reference immediates masked). The intended function of an item is the one whose slot
    range contains its index.
Nothing here loads a program (host compiles only)."""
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

import json, os, re, struct, subprocess, sys, tempfile

TOOL = {'before': env('EPASS_TOOL_BEFORE'), 'after': env('EPASS_TOOL')}


def read_bin(p):
    b = open(p, 'rb').read()
    return [struct.unpack('<Q', b[i:i + 8])[0] for i in range(0, len(b) - len(b) % 8, 8)]


def dec(r):
    code = r & 0xff
    dst = (r >> 8) & 0xf
    src = (r >> 12) & 0xf
    off = (r >> 16) & 0xffff
    off = off - 0x10000 if off & 0x8000 else off
    imm = (r >> 32) & 0xffffffff
    imm = imm - (1 << 32) if imm & 0x80000000 else imm
    return code, dst, src, off, imm


def starts_of(ins):
    v = [0]
    i = 0
    while i < len(ins):
        code, dst, src, off, imm = dec(ins[i])
        if (code == 0x85 and src == 1) or (code == 0x18 and src == 4):
            v.append(i + imm + 1)
        i += 2 if code == 0x18 else 1
    return sorted(set(v))


def func_of(starts, pc):
    k = 0
    for j, s in enumerate(starts):
        if s <= pc:
            k = j
    return k


def is_cond(code):
    cls, op = code & 7, code & 0xf0
    return cls in (5, 6) and op not in (0x00, 0x80, 0x90, 0xe0)  # not JA, CALL, EXIT, may_goto


def traps(ins):
    """first slots of poisoned trap blocks: `rX = 0; rY = *(u64 *)(rX + 0)`"""
    t = set()
    for i in range(len(ins) - 1):
        c0, d0, s0, o0, i0 = dec(ins[i])
        c1, d1, s1, o1, i1 = dec(ins[i + 1])
        if c0 == 0xb7 and i0 == 0 and c1 == 0x79 and s1 == d0 and o1 == 0:
            t.add(i)
    return t


def guard_edges(ins):
    st = starts_of(ins)
    tr = traps(ins)
    per = [0] * len(st)
    i = 0
    while i < len(ins):
        code, dst, src, off, imm = dec(ins[i])
        if is_cond(code):
            tgt = i + 1 + off
            if tgt in tr:
                per[func_of(st, i)] += 1
            if i + 1 in tr:  # inverted: falls through into the trap
                per[func_of(st, i)] += 1
        i += 2 if code == 0x18 else 1
    return per


def funcs_masked(ins):
    st = starts_of(ins)
    out = []
    for k, s in enumerate(st):
        e = st[k + 1] if k + 1 < len(st) else len(ins)
        f = []
        for r in ins[s:e]:
            code, dst, src, off, imm = dec(r)
            f.append(r & 0xffffffff if (code == 0x85 and src == 1) or (code == 0x18 and src == 4) else r)
        out.append(f)
    return out


def compile_host(tree, dump, popt, poison):
    with tempfile.NamedTemporaryFile(suffix='.bin', delete=False) as tf:
        out = tf.name
    args = [TOOL[tree], 'read', '--popt', popt, '-q', '-o', out]
    if poison:
        args[2:2] = ['--gopt', 'poison']
    p = subprocess.run(args + [dump], capture_output=True, text=True)
    if p.returncode != 0:
        os.unlink(out)
        return None, (p.stderr.strip().splitlines() or [''])[-1]
    r = read_bin(out)
    os.unlink(out)
    return r, None


def tsv(path):
    if not os.path.exists(path):
        return None
    for l in open(path, errors='replace'):
        if l.startswith('TSV\t'):
            f = l.rstrip('\n').split('\t')
            return {'status': f[2], 'rounds': f[3], 'orig': f[4], 'baseline': f[5], 'final': f[6], 'narrowed': f[10], 'popt': f[11], 'gave_up': f[12] if len(f) > 12 else ''}
    return {'status': 'NO_TSV', 'popt': '', 'final': '-'}


def items(popt):
    """[(pass, item, at)] for clamp(...) and remat(...) in a popt."""
    out = []
    for m in re.finditer(r'(clamp|remat)\(([^)]*)\)', popt):
        for it in m.group(2).split(';'):
            it = it.strip()
            if not it:
                continue
            f = it.split(':')
            at = int(f[1]) if m.group(1) == 'clamp' else int(f[0])
            out.append((m.group(1), it, at))
    return out


def analyze(rawdir, id_):
    rec = {'id': id_}
    for t in ('before', 'after'):
        rec[t] = tsv(f'{rawdir}/{t}/{id_}.out')
        err = f'{rawdir}/{t}/{id_}.err'
        e = open(err, errors='replace').read() if os.path.exists(err) else ''
        rec[t + '_unresolved'] = e.count('names no instruction')
        rec[t + '_identical_esc'] = e.count('identical to an earlier attempt')
        fb = f'{rawdir}/{t}/{id_}.final.bin'
        rec[t + '_final_len'] = os.path.getsize(fb) // 8 if os.path.exists(fb) else None
    ob = f'{rawdir}/raw/{id_}.orig.bin'
    if not os.path.exists(ob) or os.path.getsize(ob) == 0:
        rec['nfuncs'] = None
        return rec
    orig = read_bin(ob)
    st = starts_of(orig)
    rec['orig_len'] = len(orig)
    rec['nfuncs'] = len(st)
    rec['starts'] = st
    # byte identity of the final programs (map fds and kfunc ids masked: two guest processes)
    fb = [f'{rawdir}/{t}/{id_}.final.bin' for t in ('before', 'after')]
    if all(os.path.exists(f) for f in fb):
        a, b = (read_bin(f) for f in fb)
        mask = lambda v: [r & 0xffffffff if (dec(r)[0] == 0x18 and dec(r)[2] != 0) or (dec(r)[0] == 0x85 and dec(r)[2] == 2) else r for r in v]
        rec['final_identical'] = mask(a) == mask(b)
    popts = {t: (rec[t] or {}).get('popt', '') for t in ('before', 'after')}
    if len(st) < 2 or not any(items(p) for p in popts.values()):
        return rec
    with tempfile.NamedTemporaryFile('w', suffix='.dump', delete=False) as tf:
        for r in orig:
            tf.write(f'{r}\n')
        dump = tf.name
    try:
        rec['place'] = {}
        for t in ('before', 'after'):
            base, e = compile_host(t, dump, '', True)
            if base is None:
                rec['place'][t] = {'error': e}
                continue
            bf = funcs_masked(base)
            bg = guard_edges(base)
            res = {'baseline_guards': bg}
            for which in ('before', 'after'):  # the popt the loop of each tree found, compiled with this tree
                p = popts[which]
                if not items(p):
                    continue
                o, e = compile_host(t, dump, p, True)
                res[f'popt_{which}'] = {'popt': p, 'error': e} if o is None else {'popt': p, 'guards': guard_edges(o), 'changed': [x != y for x, y in zip(bf, funcs_masked(o))], 'len': len(o)}
                its = []
                for ps, it, at in items(p):
                    o, e = compile_host(t, dump, f'{ps}({it})', True)
                    intended = func_of(st, at) if at < len(orig) else None
                    if o is None:
                        its.append({'item': f'{ps}:{it}', 'at': at, 'intended': intended, 'error': e})
                        continue
                    g = guard_edges(o)
                    ch = [x != y for x, y in zip(bf, funcs_masked(o))]
                    extra = [g[k] - bg[k] for k in range(len(g))]
                    its.append({'item': f'{ps}:{it}', 'at': at, 'intended': intended, 'local': at - st[intended] if intended is not None else None,
                                'guards_added': extra, 'changed': ch,
                                'outside': sum(x for k, x in enumerate(extra) if k != intended),
                                'changed_outside': [k for k, c in enumerate(ch) if c and k != intended]})
                res[f'items_{which}'] = its
            rec['place'][t] = res
    finally:
        os.unlink(dump)
    return rec


def main():
    rawdir, out = sys.argv[1], sys.argv[2]
    rx = re.compile(sys.argv[3]) if len(sys.argv) > 3 else None
    ids = sorted(f[:-4] for f in os.listdir(f'{rawdir}/before') if f.endswith('.out'))
    with open(out, 'w') as o:
        for id_ in ids:
            if rx and not rx.search(id_):
                continue
            o.write(json.dumps(analyze(rawdir, id_)) + '\n')


if __name__ == '__main__':
    main()
