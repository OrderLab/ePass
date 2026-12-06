#!/usr/bin/env python3
"""Count the work of the 6.12 check_max_stack_depth walk for a program: it follows every call/callback-reference instruction without
memoisation, to at most 8 frames, so its cost is the number of nodes of the call TREE (one visit per call path) times the length of the
function bodies it rescans.  usage: callpaths.py OBJ PROG   or  --demo"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import elfbtf as E
from functools import lru_cache


def tree_work(o, prog, maxframes=8):
    edges = {}
    for c in o.calls:
        if c["caller"] is None or c["target"] is None:
            continue
        edges.setdefault(c["caller"].name, []).append(c["target"].name)

    @lru_cache(maxsize=None)
    def w(name, depth):
        f = o.by_name[name]
        nodes, work = 1, f.insns
        if depth + 1 >= maxframes:
            return nodes, work
        for t in edges.get(name, []):
            n2, w2 = w(t, depth + 1)
            nodes += n2
            work += w2
        return nodes, work
    return w(prog, 0)


if __name__ == "__main__":
    o = E.parse(sys.argv[1])
    n, wk = tree_work(o, sys.argv[2])
    print("call-tree nodes (paths) %d, insns scanned %d" % (n, wk))
