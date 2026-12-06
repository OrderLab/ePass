#!/usr/bin/env python3
"""cmp_events.py A B : compare two normalised event dumps of ytrun. Masks: comm of the loader (ytrun-stock/epass), and bit 0x40 (STR_READ_FAILURE,
a non-sleepable program reading user memory that is not resident yet: racy by nature, it also differs between two runs of the same original)."""
import re, sys
def norm(path):
    out = []
    for line in open(path, errors='replace'):
        line = line.rstrip('\n')
        line = re.sub(r'ytrun-(stock|epass)', 'ytrun', line)
        def f(m): return 'hflags=0x%x' % (int(m.group(1), 16) & ~0x40)
        line = re.sub(r'hflags=0x([0-9a-f]+)', f, line)
        out.append(line)
    return out
a, b = norm(sys.argv[1]), norm(sys.argv[2])
if a == b:
    print('IDENTICAL %d lines' % len(a)); sys.exit(0)
n = sum(1 for x, y in zip(a, b) if x != y) + abs(len(a) - len(b))
print('DIFFERENT: %d vs %d lines, %d differing' % (len(a), len(b), n))
shown = 0
for i, (x, y) in enumerate(zip(a, b)):
    if x != y and shown < 5:
        print(' line %d:\n  < %s\n  > %s' % (i + 1, x[:200], y[:200])); shown += 1
sys.exit(1)
