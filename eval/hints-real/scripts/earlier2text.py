#!/usr/bin/env python3
"""earlier2text.py HINTFILE DUMP PROG > records.txt: a record file of the earlier measurement ("ABS rN|fpN umin umax [smin smax]", "full" allowed, absolute
slots of the loaded program) in the section's text form, keyed by function and offset with the loaded program's
func_info (FUNC lines of an `hpload -D` dump of the same program) and its instructions (INSN lines)."""
import sys
exp, dump, prog = sys.argv[1], sys.argv[2], sys.argv[3]
ins, funcs = {}, []
for l in open(dump):
    f = l.split()
    if f[0] == 'INSN':
        ins[int(f[1])] = (int(f[2], 16), int(f[3]), int(f[4]))
    elif f[0] == 'FUNC':
        funcs.append((int(f[1]), f[2]))
funcs.sort()
if not funcs or funcs[0][0] != 0:
    funcs.insert(0, (0, prog))
funcs[0] = (0, prog)
for l in open(exp):
    if not l.strip() or l.startswith('#'):
        continue
    f = l.split()
    a, loc = int(f[0]), f[1]
    umin = 0 if f[2] == 'full' else int(f[2], 0)
    umax = 2**64 - 1 if f[3] == 'full' else int(f[3], 0)
    if len(f) >= 6:
        smin = -2**63 if f[4] == 'full' else int(f[4], 0)
        smax = 2**63 - 1 if f[5] == 'full' else int(f[5], 0)
    elif umax <= 2**63 - 1:
        smin, smax = umin, umax
    else:
        smin, smax = -2**63, 2**63 - 1
    umin, umax, smin, smax = str(umin), str(umax), str(smin), str(smax)
    start, name = [x for x in funcs if x[0] <= a][-1]
    c, d, s = ins[a]
    print('\t'.join([prog, name, str(a - start), 'generalize', loc, umin, umax, smin, smax, '0x%02x/%d/%d' % (c, d, s)]))
