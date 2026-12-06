#!/usr/bin/env python3
"""Why are states not pruned at instruction T? usage: l2_why.py LOG T [LOG ...]
For every arrival 'from X to T: <state>' (and '...: safe'), list which registers / stack slots take different values among the arrivals that were NOT pruned,
and (6.18+ logs) whether the register is live-in at T according to the 'Live regs before insn' table."""
import re, sys, collections
T = int(sys.argv[2])
log = sys.argv[1]
live = None
liverow = re.compile(r"^\s*(\d+): ([.0-9]{10}) \(")
from_re = re.compile(r"^from (\d+) to (\d+): (safe)?(.*)$")
safe_re = re.compile(r"^(\d+): safe")
arr, safe_from, plain_safe = [], 0, 0
for ln in open(log, errors="replace"):
    m = liverow.match(ln)
    if m and int(m.group(1)) == T and live is None:
        live = m.group(2)
    m = from_re.match(ln)
    if m and int(m.group(2)) == T:
        if m.group(3):
            safe_from += 1
        else:
            arr.append(m.group(4).strip())
        continue
    m = safe_re.match(ln)
    if m and int(m.group(1)) == T:
        plain_safe += 1
def parse_state(s):
    out = {}; i = 0; n = len(s)
    while i < n:
        while i < n and s[i] == ' ': i += 1
        j = i
        while j < n and s[j] != '=': j += 1
        if j >= n: break
        key = s[i:j]; k = j + 1; depth = 0
        while k < n and (depth > 0 or s[k] != ' '):
            if s[k] == '(': depth += 1
            elif s[k] == ')': depth -= 1
            k += 1
        key = re.sub(r'_[rwR]+$', '', key); key = re.sub(r'^frame\d+:', '', key)
        out[key] = s[j + 1:k]; i = k
    return out
print(f"{log}: insn {T}: arrivals not pruned (from-lines) {len(arr)}, pruned via 'from..: safe' {safe_from}, pruned via 'T: safe' {plain_safe}")
if live: print(f"live-in registers at {T} (6.18 table '.0123456789'): {live}")
sts = [parse_state(s) for s in arr]
keys = collections.Counter()
for s in sts: keys.update(s.keys())
rows = []
for k in keys:
    vals = [s.get(k) for s in sts]
    d = len(set(vals))
    if d > 1:
        rows.append((d, k, collections.Counter(vals).most_common(2)))
rows.sort(reverse=True)
print("items that differ among the arrivals that were not pruned (distinct values):")
for d, k, mc in rows[:25]:
    isreg = re.fullmatch(r"R(\d+)", k)
    tag = ""
    if live and isreg:
        r = int(isreg.group(1)); tag = " LIVE" if str(r) in live else " dead"
    print(f"  {k:>8} {d:>4}{tag}   e.g. {mc[0][0][:70] if mc[0][0] else None} | {mc[1][0][:70] if len(mc)>1 and mc[1][0] else None}")
print("distinct whole states:", len(set(arr)), "of", len(arr))
