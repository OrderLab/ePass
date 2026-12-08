#!/usr/bin/env python3
"""check-mapping.py SEARCH_OUT DUMP [PROG]

Per record: does the instruction the kernel was given at the record's insn_off equal the instruction the
record search saw?

  SEARCH_OUT  stdout of `epass-tune --records` (HINT lines: prog func off kind loc umin umax smin smax
              insn(code/dst/src) abs=N insn=code/dst/src/off/imm)
  DUMP        `hpload -D` of the load that carried the records: INSN, FUNC (func_info of that BPF_PROG_LOAD)
              and REC lines

For every HINT line of PROG (default: all): the function's start is taken from the FUNC lines of the load (an
independent source: the func_info libbpf sent), expected insn_off = start + off; a REC line must be there with
the record's location and ranges, and the INSN there must equal the search's instruction (opcode, registers,
offset, immediate; immediates that depend on the process or the layout are masked: map/BTF ids of ld_imm64,
kfunc ids, relative pseudo-call targets). Every REC must belong to a HINT. A load without func_info (libbpf
skipped it) gives no independent function start: then the search's start is used and only the instruction is
compared (marked in the CHECK line). func_info names functions by their BTF name; a record names the ELF symbol, which
for a compiler clone (GCC's foo.part.0, foo.isra.0) is looked up as foo. Prints one CHECK line per record and
a TOTAL line; exits 1 on any mismatch.
"""
import sys


def masked(code, dst, src, off, imm):
    if code == 0x18 and src not in (0, 4):
        imm = 0
    if code == 0x85 and src in (1, 2):
        imm = 0
    return (code, dst, src, off, imm)


def main():
    out, dump = sys.argv[1], sys.argv[2]
    want = sys.argv[3] if len(sys.argv) > 3 else None
    hints = []
    for line in open(out):
        f = line.rstrip('\n').split('\t')
        if f[0] != 'HINT' or len(f) < 13:
            continue
        prog, func, off, kind, loc = f[1], f[2], int(f[3]), f[4], f[5]
        if want and prog != want:
            continue
        rng = tuple(int(x) for x in f[6:10])
        abs_ = int(f[11].split('=')[1])
        c, d, s, o, i = f[12].split('=')[1].split('/')
        hints.append(dict(prog=prog, func=func, off=off, kind=kind, loc=loc, rng=rng, abs=abs_,
                          insn=masked(int(c, 16), int(d), int(s), int(o), int(i))))
    insns, funcs, recs = {}, {}, []
    for line in open(dump):
        f = line.split()
        if f[0] == 'INSN':
            insns[int(f[1])] = masked(int(f[2], 16), int(f[3]), int(f[4]), int(f[5]), int(f[6]))
        elif f[0] == 'FUNC':
            funcs.setdefault(f[2], []).append(int(f[1]))
        elif f[0] == 'REC':
            recs.append(dict(at=int(f[1]), kind=int(f[2]), lk=int(f[3]), loc=int(f[4]), rng=tuple(int(x) for x in f[5:9])))
    bad = 0
    used = set()
    same_abs = 0
    for h in hints:
        why = []
        nofi = False
        if h['func'] == h['prog'] and not funcs.get(h['func']):
            starts = [0]
        elif not funcs:
            # the load had no func_info: only the instruction at the search's offset can be compared
            starts, nofi = [h['abs'] - h['off']], True
        else:
            starts = funcs.get(h['func'], [])
            if not starts and '.' in h['func']:
                # the load's func_info carries BTF names; a compiler clone's symbol (GCC: foo.part.0) has foo there
                starts = funcs.get(h['func'].split('.')[0], [])
        if len(starts) != 1:
            why.append('function %s appears %d times in func_info' % (h['func'], len(starts)))
            exp = None
        else:
            exp = starts[0] + h['off']
        lk, loc = (1, int(h['loc'][2:])) if h['loc'].startswith('fp') else (0, int(h['loc'][1:]))
        if exp is not None:
            k = [j for j, r in enumerate(recs) if r['at'] == exp and r['lk'] == lk and r['loc'] == loc and r['rng'] == h['rng']]
            if not k:
                why.append('no record at insn %d' % exp)
            else:
                used.add(k[0])
            if insns.get(exp) != h['insn']:
                why.append('instruction at %d is %s, the search saw %s' % (exp, insns.get(exp), h['insn']))
            same_abs += exp == h['abs']
        bad += bool(why)
        print('CHECK\t%s\t%s+%d\t%s\tsearch_abs=%d\tloaded_at=%s\t%s%s' % (h['prog'], h['func'], h['off'], h['loc'], h['abs'], exp,
                                                                         'OK' if not why else 'FAIL ' + '; '.join(why),
                                                                         ' (no func_info in the load: start taken from the search)' if nofi else ''))
    extra = [r for j, r in enumerate(recs) if j not in used]
    for r in extra:
        print('CHECK\textra record at insn %d (loc %d/%d) that no search record explains\tFAIL' % (r['at'], r['lk'], r['loc']))
    bad += len(extra)
    print('TOTAL\trecords=%d\tok=%d\tfail=%d\tsame_offset_as_search=%d' % (len(hints), len(hints) - (bad - len(extra)), bad, same_abs))
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
