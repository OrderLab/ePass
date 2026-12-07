#!/usr/bin/env python3
"""results/behaviour.md from results/behaviour/<guest>/*.txt|err (ytrun dumps); the reference for every cell is the 6.12.120 original of the same commit (clang 18 release)"""
import os, re, subprocess, sys, collections
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
Y = os.path.normpath(os.path.join(HERE, '..')) + '/'    # cost/tracexec: results/ and scripts/ live here
X = (os.environ.get('EVAL_COST_WORK') or os.path.join(os.environ.get('EVAL_RAW') or sys.exit('EVAL_RAW is not set; run: . eval/env.sh'), 'cost')) + '/tracexec/'   # raw inputs (large, not committed)

B = X + 'results/behaviour/'
G = [('g6666', '6.6.66'), ('g66b', '6.6.163'), ('g612d', '6.12.120')]
sys.path.insert(0, HERE)
def garbage_filter(lines):
    # GARBAGE_FILTER: tracexec at these commits reads envp of a NATIVE execveat from the wrong register (PT_REGS_PARM4 = rcx instead of r10), so the exec event has
    # PTR_READ_FAILURE (0x10), a garbage envc and thousands of garbage string records whose number depends on user memory (it differs between two runs of the SAME original).
    # For such events keep the argv strings (id < argc) and drop the rest and envc; everything else is compared.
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
        if m and m.group(1) in bad: l = re.sub(r' id=\d+', ' id=*', l, count=1)   # the local counter continues after the garbage strings
        out.append(l)
    return out

def norm(path, loose=False):
    out = []
    for line in open(path, errors='replace'):
        line = re.sub(r'ytrun-(stock|epass)', 'ytrun', line.rstrip('\n'))
        line = re.sub(r'hflags=0x([0-9a-f]+)', lambda m: 'hflags=0x%x' % (int(m.group(1), 16) & ~0x40), line)
        if loose: line = re.sub(r'ino=\d+', 'ino=*', re.sub(r'mnt=\d+', 'mnt=*', line))
        out.append(line)
    return garbage_filter(out)
def cmp(a, b, loose=False):
    if not (os.path.exists(a) and os.path.exists(b)): return None
    x, y = norm(a, loose), norm(b, loose)
    if not x or not y: return None
    if x == y: return 'identical (%d lines)' % len(x)
    return 'DIFFERENT (%d vs %d lines, %d differ)' % (len(x), len(y), sum(1 for p, q in zip(x, y) if p != q) + abs(len(x) - len(y)))
def stats(path):
    d = {}
    if os.path.exists(path):
        for line in open(path, errors='replace'):
            m = re.match(r'STATS prog=(\S+) run_cnt=(\d+) run_time_ns=(\d+) jited=(\d+)', line)
            if m: d[m.group(1)] = (int(m.group(2)), int(m.group(3)), int(m.group(4)))
    return d
def loaded(path):
    if not os.path.exists(path): return 'n/a'
    t = open(path, errors='replace').read()
    if 'LOAD FAILED' in t: return 'LOAD FAILED (E2BIG)' if '-7' in t else 'LOAD FAILED'
    m = re.search(r'ytrun: (\d+) programs loaded, (\d+) attached', t)
    return '%s loaded / %s attached' % (m.group(1), m.group(2)) if m else '?'
out = ['# Does the repaired program still work? Differential behaviour of original versus ePass-repaired tracexec BPF programs\n']
out.append('Method: `tools/src/ytrun.c` is a minimal libbpf loader that sets what tracexec\'s userspace sets in "spawn a command" mode (rodata `follow_fork=1`, `tracee_pid`, `tracee_pidns_inum`, `max_num_cpus`, `cache` size), loads and attaches every program (fentry/fexit on the exec syscalls incl. the 32-bit compat entries, tp_btf fork, tp exit), '
           'starts `scripts/workload.sh` in a stopped child, and dumps the ring buffer as text (pids numbered by first appearance, no event ids or timestamps). The workload is sequential: 15 plain commands (argv/env strings, 300 arguments, open fds on regular files, /dev/null, a relative cwd, a shell exit code), '
           'and the execveat (path, fd + AT_EMPTY_PATH, dirfd-relative) and 32-bit compat (`int 0x80` execve and execveat, freestanding i386 helper) entry points: 38 exec events, 119,893 string records, 120,744 lines in total. '
           'The comparison masks the loader\'s comm and bit 0x40 (STR_READ_FAILURE: a non-sleepable program reading a user page that is not resident; it differs between two runs of the same original). '
           'Two runs of the same original are identical after that masking (checked on 6.12.120).\n')
out.append('The tracee-side events do not depend on the compiler (the original objects of one commit give identical dumps; v0.8.0 differs from the two later commits in the event format), so the original of the same commit on 6.12.120 '
           '(clang 18 release build, `<g612d>/orig.<commit>_c18_rel`; it loads there) is the reference for every cell of every kernel. *Repaired* = the object loaded through the libbpf hook with the tuned `LIBBPF_EPASS_POPT_<prog>` of that kernel\'s own search (`popts/`), all ten programs through ePass.\n')
out.append('| kernel | commit | clang | original | repaired | repaired vs original on the same kernel | repaired vs the 6.12.120 original of the same commit (mount ids and inode numbers masked: different VMs) |')
out.append('|---|---|---|---|---|---|---|')
sums = collections.Counter()
for g, kern in G:
    d = B + g + '/'
    if not os.path.isdir(d): continue
    labs = sorted({f[4:-4] for f in os.listdir(d) if f.startswith('rep.') and f.endswith('.txt')})
    for lab in labs:
        c, cl, _ = lab.split('_')
        o_state = loaded(d + 'orig.%s.err' % lab)
        r_state = loaded(d + 'rep.%s.err' % lab)
        same = cmp(d + 'orig.%s.txt' % lab, d + 'rep.%s.txt' % lab) if o_state.endswith('attached') else 'original does not load'
        ref = cmp(B + 'g612d/orig.%s_c18_rel.txt' % c, d + 'rep.%s.txt' % lab, loose=True)
        out.append('| %s | %s | %s | %s | %s | %s | %s |' % (kern, c, cl[1:], o_state, r_state, same or 'n/a', ref or 'n/a'))
        sums[(kern, 'repaired runs')] += 1
        if ref and ref.startswith('identical'): sums[(kern, 'identical to reference')] += 1
        if o_state.startswith('LOAD FAILED') and r_state.endswith('attached'): sums[(kern, 'original rejected, repaired object runs')] += 1
        if o_state.endswith('attached') and same and same.startswith('identical'): sums[(kern, 'original loads, identical')] += 1
        if o_state.endswith('attached'): sums[(kern, 'original loads')] += 1
out.append('\n## Counts\n')
out.append('| kernel | repaired objects run | identical to the 6.12.120 original of the same commit | original rejected and repaired object runs | original loads | ... and its events are identical |')
out.append('|---|---|---|---|---|---|')
for g, kern in G:
    out.append('| %s | %d | %d | %d | %d | %d |' % (kern, sums[(kern, 'repaired runs')], sums[(kern, 'identical to reference')], sums[(kern, 'original rejected, repaired object runs')], sums[(kern, 'original loads')], sums[(kern, 'original loads, identical')]))
# run-time statistics
out.append('\n## Run time of the programs (kernel.bpf_stats_enabled, one workload run, summed `run_time_ns` / `run_cnt`; noisy: shared host, one run each)\n')
out.append('| kernel | object | program | original ns/run | repaired ns/run | repaired/original | jited bytes orig -> repaired |')
out.append('|---|---|---|---|---|---|---|')
for g, kern in G:
    d = B + g + '/'
    if not os.path.isdir(d): continue
    for lab in ('e50de2f_c18_rel', 'e50de2f_c21_rel', 'de25344_c18_rel'):
        so, sr = stats(d + 'orig.%s.err' % lab), stats(d + 'rep.%s.err' % lab)
        if not so or not sr: continue
        for p in ('sys_execve', 'compat_sys_execve', 'sys_execveat', 'compat_sys_execveat'):
            if p in so and p in sr and so[p][0] and sr[p][0]:
                a, b = so[p][1] / so[p][0], sr[p][1] / sr[p][0]
                out.append('| %s | %s | %s | %.0f | %.0f | %.2f | %d -> %d |' % (kern, lab, p, a, b, b / a, so[p][2], sr[p][2]))
try:
    out.append(open(Y + 'scripts/runtime_section.md').read())
except OSError:
    pass
open(Y + 'results/behaviour.md', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out[8:40]))

# PROVENANCE_HOOK
import re as _re
for _f in ('results/table_repro.md','results/table_repair.md','results/headroom.md','results/behaviour.md','results/flips.md'):
    _p = Y + _f
    try: _t = open(_p).read()
    except OSError: continue
    if 'Provenance (applies' in _t: continue
    _a, _b = _t.split('\n', 1)
    open(_p, 'w').write(_a + '\n\n' + open(Y + 'scripts/provenance.md').read() + '\n' + _b.lstrip('\n'))
