#!/usr/bin/env python3
"""table-mapping.py OUT.md RAWDIR...: the offset test over a MODE=all run (every candidate a record): for every program,
check-mapping.py on its search output and the dump of the load that carried the records; one summary table, and the
CHECK lines of every failure."""
import glob, os, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
tot = dict(programs=0, multi=0, records=0, ok=0, fail=0, same=0, sub=0, nofi=0)
fails, shared = [], {}
for rd in sys.argv[2:]:
    for s in sorted(glob.glob(rd + '/out/search/*.txt')):
        pid = os.path.basename(s)[:-4]
        d = '%s/out/dump/%s.dump' % (rd, pid)
        if not os.path.exists(d):
            continue
        r = subprocess.run(['python3', '-I', os.path.join(here, 'check-mapping.py'), s, d], capture_output=True, text=True)
        lines = r.stdout.splitlines()
        t = dict(x.split('=') for x in lines[-1].split('\t')[1:])
        tot['programs'] += 1
        tot['records'] += int(t['records'])
        tot['ok'] += int(t['ok'])
        tot['fail'] += int(t['fail'])
        tot['same'] += int(t['same_offset_as_search'])
        tot['nofi'] += sum('no func_info' in l for l in lines)
        funcs = [l.split() for l in open(d) if l.startswith('FUNC')]
        tot['multi'] += len(funcs) > 1
        tot['sub'] += sum(1 for l in lines if l.startswith('CHECK') and l.split('\t')[2].split('+')[0] != l.split('\t')[1])
        obj = pid.rsplit('__', 1)[0]
        for f in funcs[1:]:
            shared.setdefault((obj, f[2]), set()).add(int(f[1]))
        fails += [pid + ': ' + l for l in lines if 'FAIL' in l]
out = ['# Offset test: where each record lands in the program the kernel is given', '',
       'Every join-block candidate of every program made a record (`MODE=all`), the objects written by `epass-tune`, loaded by '
       '`hpload -D` with the repository\'s libbpf; per record, the instruction in the `BPF_PROG_LOAD` attributes at the record\'s '
       '`insn_off` against the instruction the search saw (opcode, registers, offset, immediate; relocated immediates masked), with '
       'the function\'s start taken from the `func_info` libbpf sent (`check-mapping.py`).', '',
       '| | |', '|---|---|',
       '| programs | %d |' % tot['programs'], '| of them with several functions | %d |' % tot['multi'],
       '| subprograms placed at different slots in different programs of one object | %d |' % sum(1 for v in shared.values() if len(v) > 1),
       '| records | %d |' % tot['records'], '| records inside a subprogram | %d |' % tot['sub'],
       '| on the instruction the search saw | %d |' % tot['ok'], '| failures | %d |' % tot['fail'],
       '| checked without func_info in the load (start from the search) | %d |' % tot['nofi'],
       '| at the same index as in the search driver\'s own load | %d |' % tot['same'], '']
out += ['* ' + f for f in fails[:40]]
open(sys.argv[1], 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
