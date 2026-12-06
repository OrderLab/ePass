#!/usr/bin/env python3
"""Summarise a (tail of a) level-2 verifier log: which instructions are visited most, how many states
were pruned there, and which registers / stack slots differ between the states that arrive.

usage: l2_analyze.py LOG [--top N] [--max-states M]
"""
import re, sys, collections
log = sys.argv[1]
top = 8
if '--top' in sys.argv:
    top = int(sys.argv[sys.argv.index('--top') + 1])
insn_re = re.compile(r'^\s*(\d+): \(([0-9a-f]{2})\)')
from_re = re.compile(r'^from (\d+) to (\d+): (?:safe)?(.*)$')
safe_re = re.compile(r'^(\d+): safe\b')
visits = collections.Counter()
safes = collections.Counter()
states = collections.defaultdict(list)       # target insn -> list of (from, state-string)
n_lines = 0
last_insn = None
first_insn_seen = None
with open(log, errors='replace') as f:
    for ln in f:
        n_lines += 1
        m = insn_re.match(ln)
        if m:
            i = int(m.group(1)); visits[i] += 1; last_insn = i; continue
        m = safe_re.match(ln)
        if m:
            safes[int(m.group(1))] += 1; continue
        m = from_re.match(ln)
        if m:
            states[int(m.group(2))].append((int(m.group(1)), m.group(3).strip()))
def parse_state(s):
    """'R1=scalar(...) R2_w=fp-8 fp-8=mmmm????' -> {'R1': 'scalar(...)', ...}; handles nested parens."""
    out = {}
    i = 0
    n = len(s)
    while i < n:
        while i < n and s[i] == ' ':
            i += 1
        j = i
        while j < n and s[j] != '=':
            j += 1
        if j >= n:
            break
        key = s[i:j]
        k = j + 1
        depth = 0
        while k < n and (depth > 0 or s[k] != ' '):
            if s[k] == '(':
                depth += 1
            elif s[k] == ')':
                depth -= 1
            k += 1
        key = re.sub(r'_[rwR]+$', '', key)
        key = re.sub(r'^frame\d+:', '', key)
        out[key] = s[j + 1:k]
        i = k
    return out
def kind(v):
    if re.fullmatch(r'-?\d+|0x[0-9a-f]+', v):
        return 'const'
    m = re.match(r'(\w+)', v)
    return m.group(1) if m else v
tot = sum(visits.values())
print(f'lines={n_lines} insn-visits={tot} distinct-insns={len(visits)} safe-prunes={sum(safes.values())} jump-target-states={sum(len(v) for v in states.values())}')
hot = [i for i, _ in visits.most_common() if i in states][:top]
print(f'{"insn":>6} {"visits":>8} {"safe":>7} {"states":>7} {"distinct":>8}  varying registers (distinct values; kind)')
for h in hot:
    sts = [parse_state(s) for _, s in states[h]]
    keys = collections.Counter()
    for s in sts:
        keys.update(s.keys())
    vary = []
    for k in sorted(keys, key=lambda x: (x[0] != 'R', len(x), x)):
        vals = {s.get(k) for s in sts}
        if len(vals) > 1:
            kinds = collections.Counter(kind(s[k]) for s in sts if k in s)
            vary.append((len(vals), k, dict(kinds.most_common(3))))
    vary.sort(reverse=True)
    distinct = len({tuple(sorted(s.items())) for s in sts})
    desc = '; '.join(f'{k}:{n} {kd}' for n, k, kd in vary[:8]) or '(none differ)'
    print(f'{h:>6} {visits[h]:>8} {safes[h]:>7} {len(sts):>7} {distinct:>8}  {desc}')
# example: two consecutive different states at the hottest target
if hot:
    h = hot[0]
    seen = []
    for fr, s in states[h]:
        if s not in seen:
            seen.append(s)
        if len(seen) >= 3:
            break
    print(f'\nexample states at insn {h} (first 3 distinct):')
    for s in seen:
        print('  ', s[:400])
