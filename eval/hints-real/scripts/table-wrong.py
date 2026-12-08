#!/usr/bin/env python3
"""table-wrong.py OUT.md WRONG.txt...: deliberately wrong records (vm/guest-wrong.sh) against the stock load of the
same program: verdict, count, xlated hash, BPF_PROG_LOAD calls, and what libbpf said."""
import re, sys
kv = lambda s: dict(re.findall(r'(\w+)=("[^"]*"|\S+)', s))
out = ['# Wrong records never turn a loading program into a failing one', '',
       '| case | kernel | stock: verdict, count | with the records: verdict, count | same xlated | loads | libbpf |', '|---|---|---|---|---|---|---|']
for f in sys.argv[2:]:
    st, wi, msg = {}, {}, {}
    kernel = 'hint channel' if 'vanilla' not in f else 'unmodified 6.12.120'
    for l in open(f):
        w = l.rstrip('\n').split(' ', 2)
        if len(w) < 3:
            continue
        {'STOCK': st, 'WITH': wi, 'MSG': msg}.get(w[0], {})[w[1]] = w[2]
    for k in sorted(st):
        s, d = kv(st[k]), kv(wi.get(k, ''))
        m = msg.get(k, '')
        said = []
        for pat, txt in (('ignoring malformed', 'malformed section ignored'), ('no program', 'unknown program'), ('names no function', 'no such function'),
                         ('past the end', 'past the function end'), ('is not an instruction', 'second half of ld_imm64'),
                         ('was made for opcode', 'opcode differs'), ('failed: -EINVAL', 'kernel refused (-EINVAL), loaded again without'),
                         ('failed: -E2BIG', 'kernel refused (-E2BIG), loaded again without'), ('failed: -E', 'load with records failed, loaded again without'),
                         ('loaded with', 'sent and accepted')):
            if pat in m and txt not in said and not (txt.startswith('load with') and any(x.startswith('kernel') for x in said)):
                said.append(txt)
        out.append('| %s | %s | %s %s | %s %s | %s | %s | %s |' % (k, kernel, s.get('verdict'), s.get('processed'), d.get('verdict'), d.get('processed'),
                   'yes' if s.get('xlated_hash') == d.get('xlated_hash') else 'NO', d.get('loads'), '; '.join(said) or '-'))
open(sys.argv[1], 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
