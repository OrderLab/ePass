#!/usr/bin/env python3
"""Pair 'no hint' / 'hint' RESULT lines of a vm log into a markdown table."""
import re, sys
rows = []
cur = None
for l in open(sys.argv[1], errors='replace'):
    if l.startswith('RESULT'):
        f = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', l))
        rows.append(f)
i = 0
print('| program | stock verdict | stock insns | hint verdict | hint insns | hint records | applied | ignored |')
print('|---|---|---|---|---|---|---|---|')
while i + 1 < len(rows):
    a, b = rows[i], rows[i + 1]
    if a['prog'] == b['prog'] and 'hints' not in a and 'hints' in b:
        sm = a.get('msg', '').strip('"')[:38]
        print(f"| {a['prog']} | {a['verdict']}{' (' + sm + ')' if sm else ''} | {a['insns']} | {b['verdict']}{' (' + b.get('msg','').strip(chr(34))[:38] + ')' if b.get('msg') else ''} | {b['insns']} | {b['hints']} | {b['applied']} | {b['ignored']} |")
        i += 2
    else:
        i += 1
