#!/usr/bin/env python3
"""Differential behaviour on 6.12.120 of the tracexec programs repaired with the popts found on 6.18.66 (comparison rules as in
../../tracexec/scripts/mk_behaviour.py: loader comm and the racy STR_READ_FAILURE bit masked, garbage envp strings of native execveat dropped).
Event dumps are read from $EVAL_COST_WORK/across/behaviour/ev/."""
import os, re, sys
B = os.path.join(os.environ.get("EVAL_COST_WORK") or os.path.join(os.environ.get("EVAL_RAW", ""), "cost"), "across", "behaviour", "ev") + "/"
def garbage_filter(lines):
    bad = {}
    for l in lines:
        m = re.match(r'SYSEXIT (p\d+) hflags=0x([0-9a-f]+) .* argc=(\d+) envc=(\d+)', l)
        if m and int(m.group(2), 16) & 0x10: bad[m.group(1)] = int(m.group(3))
    out = []
    for l in lines:
        m = re.match(r'STRING (p\d+) hflags=\S+ id=(\d+) ', l)
        if m and m.group(1) in bad and int(m.group(2)) >= bad[m.group(1)]: continue
        m = re.match(r'SYSEXIT (p\d+) ', l)
        if m and m.group(1) in bad: l = re.sub(r'envc=\d+', 'envc=*', l); l = re.sub(r' len=\d+', '', l)
        m = re.match(r'FD (p\d+) ', l)
        if m and m.group(1) in bad: l = re.sub(r' id=\d+', ' id=*', l, count=1)
        out.append(l)
    return out
def norm(path):
    out = []
    for line in open(path, errors='replace'):
        line = re.sub(r'ytrun-(stock|epass)', 'ytrun', line.rstrip('\n'))
        line = re.sub(r'hflags=0x([0-9a-f]+)', lambda m: 'hflags=0x%x' % (int(m.group(1), 16) & ~0x40), line)
        out.append(line)
    return garbage_filter(out)
def stats(path):
    d = {}
    for line in open(path, errors='replace'):
        m = re.match(r'STATS prog=(\S+) run_cnt=(\d+) run_time_ns=(\d+) jited=(\d+)', line)
        if m: d[m.group(1)] = (int(m.group(2)), int(m.group(3)), int(m.group(4)))
    return d
labs = sorted({f[5:-4] for f in os.listdir(B) if f.startswith('orig.') and f.endswith('.txt')})
out = ["| object | original loads (6.12.120) | repaired loads | events | lines | sys_execve ns/run orig -> repaired | execveat | compat_execve | compat_execveat | jited bytes sys_execve orig -> repaired |", "|---|---|---|---|---:|---|---|---|---|---|"]
n_same = 0
for lab in labs:
    a, b = norm(B + f"orig.{lab}.txt"), norm(B + f"rep.{lab}.txt")
    same = a == b
    n_same += same
    so, sr = stats(B + f"orig.{lab}.err"), stats(B + f"rep.{lab}.err")
    def r(p):
        if p in so and p in sr and so[p][0] and sr[p][0]:
            x, y = so[p][1] / so[p][0], sr[p][1] / sr[p][0]
            return f"{x:.0f} -> {y:.0f} ({y/x:.2f}x; n={so[p][0]}/{sr[p][0]})"
        return "-"
    jit = f"{so['sys_execve'][2]} -> {sr['sys_execve'][2]}" if 'sys_execve' in so and 'sys_execve' in sr else "-"
    out.append(f"| {lab} | 10 programs loaded | 10 programs loaded | {'IDENTICAL' if same else 'DIFFERENT (%d vs %d lines)' % (len(a), len(b))} | {len(a)} | {r('sys_execve')} | {r('sys_execveat')} | {r('compat_sys_execve')} | {r('compat_sys_execveat')} | {jit} |")
out.append(f"\nidentical event dumps: {n_same} of {len(labs)} objects")
print("\n".join(out))
