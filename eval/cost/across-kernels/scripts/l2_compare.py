#!/usr/bin/env python3
"""Compare level-2 logs of one program on several kernels. usage: l2_compare.py OBJ PROG SETNAME LOG12 LOG18 [LOG728]
Per instruction: visits (instruction lines), prunes ('N: safe'); static SCCs of the program CFG (Tarjan, program function only)."""
import re, sys, collections, os, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import funcs_bytes, SETDIR
obj, prog, setname = sys.argv[1:4]
logs = sys.argv[4:]
names = os.environ.get("L2NAMES", "6.12,6.18,7.2.8").split(",")[:len(logs)]
code = funcs_bytes(f"{SETDIR[setname]}/{obj}")[prog][1]
n = len(code) // 8
ins = [struct.unpack_from("<BBhi", code, i * 8) for i in range(n)]
succ = [[] for _ in range(n)]
i = 0
while i < n:
    op, regs, off, imm = ins[i]
    cls = op & 7
    width = 2 if op == 0x18 else 1
    nxt = i + width
    if cls in (5, 6):
        if op == 0x95:
            pass
        elif op == 0x85:
            if nxt < n: succ[i].append(nxt)
        elif op == 0x05 or (cls == 6 and op == 0x06):
            t = i + 1 + (imm if cls == 6 else off)
            succ[i].append(t)
        else:
            succ[i].append(nxt); succ[i].append(i + 1 + off)
    elif nxt < n:
        succ[i].append(nxt)
    i = nxt
# iterative Tarjan
index = {}; low = {}; stack = []; onst = set(); comp = {}; cid = 0; idx = 0
for root in range(n):
    if root in index: continue
    work = [(root, 0)]
    while work:
        v, pi = work.pop()
        if pi == 0:
            index[v] = low[v] = idx; idx += 1; stack.append(v); onst.add(v)
        done = True
        for k in range(pi, len(succ[v])):
            w = succ[v][k]
            if w not in index:
                work.append((v, k + 1)); work.append((w, 0)); done = False; break
            elif w in onst:
                low[v] = min(low[v], index[w])
        if done:
            if low[v] == index[v]:
                members = []
                while True:
                    w = stack.pop(); onst.discard(w); members.append(w)
                    if w == v: break
                if len(members) > 1 or v in succ[v]:
                    for w in members: comp[w] = cid
                    cid += 1
            if work:
                u = work[-1][0]
                low[u] = min(low[u], low[v])
insn_re = re.compile(r"^\s*(\d+): (?:[.0-9]{10} )?\(([0-9a-f]{2})\)")
safe_re = re.compile(r"^(\d+): safe")
from_safe_re = re.compile(r"^from (\d+) to (\d+): safe")
res = []
for lg in logs:
    visits = collections.Counter(); safes = collections.Counter()
    for ln in open(lg, errors="replace"):
        m = insn_re.match(ln)
        if m: visits[int(m.group(1))] += 1; continue
        m = safe_re.match(ln)
        if m: safes[int(m.group(1))] += 1; continue
        m = from_safe_re.match(ln)
        if m: safes[int(m.group(2))] += 1
    res.append((visits, safes))
print(f"program {obj} / {prog}: {n} insns; {len({v for v in comp.values()})} SCCs (loops) covering {len(comp)} insns; back-edges only inside SCCs")
print(f"{'kernel':>6} {'visits total':>13} {'in SCC':>9} {'outside':>9} {'safe total':>11} {'safe in SCC':>11} {'safe outside':>12} {'distinct insns':>14}")
for nm, (v, s) in zip(names, res):
    tot = sum(v.values()); ins_scc = sum(c for i, c in v.items() if i in comp)
    st = sum(s.values()); ss = sum(c for i, c in s.items() if i in comp)
    print(f"{nm:>6} {tot:>13} {ins_scc:>9} {tot-ins_scc:>9} {st:>11} {ss:>11} {st-ss:>12} {len(v):>14}")
if len(res) >= 2:
    v0, s0 = res[0]; v1, s1 = res[1]
    diff = sorted(((v1[i] - v0[i], i) for i in set(v0) | set(v1)), reverse=True)
    print(f"\nlargest per-insn visit increases {names[0]} -> {names[1]} (insn, SCC id or -, visits {names[0]}, visits {names[1]}, safe {names[0]}, safe {names[1]}):")
    for d, i in diff[:15]:
        print(f"{i:>6} scc={comp.get(i,'-')!s:>3} {v0[i]:>7} {v1[i]:>7}  safe {s0[i]:>6} {s1[i]:>6}  op={ins[i][0]:02x}")
    ex = sum(max(0, d) for d, i in diff if i in comp); exo = sum(max(0, d) for d, i in diff if i not in comp)
    print(f"\nsum of positive visit increases: inside SCCs {ex}, outside SCCs {exo}")
    # per-SCC totals
    per = collections.defaultdict(lambda: [0, 0, 0, 0, 0])
    for i, c in comp.items():
        p = per[c]; p[0] += 1; p[1] += v0[i]; p[2] += v1[i]; p[3] += s0[i]; p[4] += s1[i]
    print(f"\nper SCC: id, insns, visits {names[0]}, visits {names[1]}, safe {names[0]}, safe {names[1]}")
    for c, p in sorted(per.items(), key=lambda x: -(x[1][2] - x[1][1]))[:8]:
        print(c, *p)
