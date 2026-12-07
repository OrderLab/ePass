#!/usr/bin/env python3
"""mk_runtime.py <dir with rt.orig.N.err / rt.rep.N.err> <kernel> <object> : the run-time section of results/behaviour.md (median of the per-run ns per program run)"""
import glob, os, re, statistics, sys
d, kernel, obj = sys.argv[1:4]
def stats(path):
    r = {}
    for line in open(path, errors='replace'):
        m = re.match(r'STATS prog=(\S+) run_cnt=(\d+) run_time_ns=(\d+)', line)
        if m and int(m.group(2)): r[m.group(1)] = int(m.group(3)) / int(m.group(2))
    return r
orig = [stats(p) for p in sorted(glob.glob(os.path.join(d, 'rt.orig.*.err')))]
rep = [stats(p) for p in sorted(glob.glob(os.path.join(d, 'rt.rep.*.err')))]
n = min(len(orig), len(rep))
out = ['## Run-time cost, repeated (%s, %s, original vs repaired, %d alternating runs each, median ns per program run over the whole workload)\n' % (kernel, obj, n),
       '| program | original median | min-max | repaired median | min-max | repaired/original |', '|---|---|---|---|---|---|']
for p in ('sys_execve', 'compat_sys_execve', 'sys_execveat', 'compat_sys_execveat', 'sys_exit_execve', 'trace_fork', 'handle_exit'):
    a = [x[p] for x in orig if p in x]; b = [x[p] for x in rep if p in x]
    if not a or not b: continue
    ma, mb = statistics.median(a), statistics.median(b)
    out.append('| %s | %.0f | %.0f-%.0f | %.0f | %.0f-%.0f | %.2f |' % (p, ma, min(a), max(a), mb, min(b), max(b), mb / ma))
print('\n'.join(out))
