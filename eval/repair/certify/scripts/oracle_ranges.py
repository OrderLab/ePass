#!/usr/bin/env python3
"""python3 -I oracle_ranges.py LOG OUT [--show AT REG]
Read a level-2 verifier log of the ORIGINAL program from the newer kernel (7.2.8) and write, for every instruction index AT
and scalar register REG, the union over every visit of the range held *before* AT:  'AT REG UMIN UMAX SMIN SMAX'.
Replay: a line 'N: R1=.. R6=..' or 'from A to N: R1=..' (full state, new path) replaces the register file; an instruction
line 'N: (op) insn ; R1=.. R6=..' is first recorded with the current registers, then the registers after ';' are updated.
Frame>0 lines (bpf-to-bpf callees) are ignored; programs with such lines are reported as 'subprogs' (ranges not trusted)."""
import re, sys
U64 = (1 << 64) - 1
def parse_regs(s):
    """'R1=ctx() R6=scalar(...) R7=0' -> {1: (type, dict)}"""
    out = {}
    i = 0
    for m in re.finditer(r'(?:^|\s)R(\d+)=', s):
        pass
    pos = [(m.start(), m.end(), int(m.group(1))) for m in re.finditer(r'(?:^|\s)R(\d+)=', s)]
    for k, (st, en, n) in enumerate(pos):
        end = pos[k + 1][0] if k + 1 < len(pos) else len(s)
        out[n] = parse_state(s[en:end].strip())
    return out
def parse_state(t):
    m = re.match(r'^(-?\d+|0x[0-9a-fA-F]+)$', t)
    if m:   # constant scalar
        v = int(t, 0)
        return ('scalar', {'umin': v & U64, 'umax': v & U64, 'smin': (v if v < (1 << 63) else v - (1 << 64)) if v >= 0 else v, 'smax': (v if v < (1 << 63) else v - (1 << 64)) if v >= 0 else v})
    m = re.match(r'^(\w+)\((.*)\)\s*$', t) or re.match(r'^(\w+)(.*)$', t)
    if not m: return ('?', {})
    ty, body = m.group(1), m.group(2)
    if ty != 'scalar': return (ty, {})
    r = {'umin': 0, 'umax': U64, 'smin': -(1 << 63), 'smax': (1 << 63) - 1}
    # drop var_off=(a; b) to avoid its separators
    body = re.sub(r'var_off=\([^)]*\)', '', body)
    for part in body.split(','):
        part = part.strip()
        if '=' not in part: continue
        keys = part.split('=')
        val = keys[-1]
        try: v = int(val, 0)
        except ValueError: continue
        for k in keys[:-1]:
            if k in ('smin', 'smax'): r[k] = v if v < (1 << 63) else v - (1 << 64)
            elif k in ('umin', 'umax'): r[k] = v & U64
    return ('scalar', r)
def replay(lines):
    cur = {}
    acc = {}      # (at, reg) -> [umin, umax, smin, smax] or None if a non-scalar visit occurred
    subprogs = False
    for ln in lines:
        if ln.startswith('frame') or ln.startswith(' frame') or 'func#' in ln and ln.startswith('func#'):
            if ln.startswith(' frame1') or ln.startswith('frame1'): subprogs = True
            continue
        m = re.match(r'^from (\d+) to (\d+): (.*)$', ln)
        if m:
            body = m.group(3)
            if body.strip() == 'safe' or body.startswith('safe'): continue
            cur = parse_regs(' ' + body); continue
        m = re.match(r'^(\d+): ((?:R\d+=).*)$', ln)
        if m:
            # a line `N: R1=.. R6=..` before an instruction lists only the registers touched since the last print: merge
            cur.update(parse_regs(' ' + m.group(2))); continue
        m = re.match(r'^(\d+): \(([0-9a-f]{2})\)(.*)$', ln)
        if m:
            at = int(m.group(1))
            for reg, (ty, r) in cur.items():
                key = (at, reg)
                if ty != 'scalar':
                    acc[key] = None; continue
                a = acc.get(key, 'new')
                if a is None: continue
                if a == 'new': acc[key] = [r['umin'], r['umax'], r['smin'], r['smax']]
                else: acc[key] = [min(a[0], r['umin']), max(a[1], r['umax']), min(a[2], r['smin']), max(a[3], r['smax'])]
            rest = m.group(3)
            if ' ; ' in rest or ';' in rest:
                post = rest.split(';', 1)[1]
                if ' frame' in post: subprogs = True
                cur.update(parse_regs(' ' + post))
            if m.group(2) == '85':   # call: r1-r5 are scratched
                for r in range(1, 6):
                    if r in cur and not (f' R{r}=' in (' ' + rest.split(';', 1)[1] if ';' in rest else '')): cur.pop(r, None)
            continue
    return {k: v for k, v in acc.items() if v is not None}, subprogs
if __name__ == '__main__':
    lines = open(sys.argv[1], errors='replace').read().splitlines()
    acc, subprogs = replay(lines)
    with open(sys.argv[2], 'w') as o:
        for (at, reg), v in sorted(acc.items()):
            o.write(f'{at} {reg} {v[0]} {v[1]} {v[2]} {v[3]}\n')
    print(f'{len(acc)} entries, subprogs={subprogs}')
    if '--show' in sys.argv:
        i = sys.argv.index('--show'); at, reg = int(sys.argv[i+1]), int(sys.argv[i+2])
        print((at, reg), acc.get((at, reg)))
