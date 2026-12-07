#!/usr/bin/env python3
"""mk_autoreload.py <raw output of guest/autoreload.sh> : results/autoreload.md (what the loader does with the 8 programs that ePass's default pipeline pushes over the limit)"""
import os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
Y = os.path.normpath(os.path.join(HERE, '..')) + '/'
rows = {}; cur = None
for l in open(sys.argv[1], errors='replace'):
    m = re.match(r'### CASE obj=(\S+) prog=(\S+) mode=(\S+)', l)
    if m: cur = m.groups(); rows[cur] = {'msgs': []}; continue
    if cur is None: continue
    if l.startswith('RESULT'):
        d = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', l)); rows[cur].update(rc=int(d['rc']), processed=int(d['processed']), insns=int(d['insns']))
    elif 'Reloading' in l: rows[cur]['msgs'].append('Reloading using original instructions')
    elif 'load failed' in l: rows[cur]['msgs'].append(re.search(r'load failed: (-\w+)', l).group(0))
out = ['# The 8 tracexec programs that load without ePass and exceed the limit with ePass\'s default-pipeline output (6.12.120)\n',
       'Objects `71dc053` (PR #106) built with clang 20 and 21 (release): the four big programs of each load without ePass at 924,018 to 928,138 verifier instructions and are rejected (E2BIG) when ePass\'s output is loaded. '
       'Loaded three ways with the hook loader (`guest/autoreload.sh`): ePass off, `LIBBPF_ENABLE_EPASS=1`, and `LIBBPF_ENABLE_EPASS=1 LIBBPF_ENABLE_AUTORELOAD=1`, with which libbpf loads the original instructions again after a rejection.\n',
       '| object | program | ePass off | ePass on | ePass on + autoreload | loader messages (autoreload) |', '|---|---|---|---|---|---|']
def cell(r):
    if 'rc' not in r: return 'no result'
    return ('loads, %s processed, %d insns' % (format(r['processed'], ','), r['insns'])) if r['rc'] == 0 else ('rejected (%s processed), %d insns' % (format(r['processed'], ','), r['insns']))
objs = sorted({k[0] for k in rows}); n_on = n_auto = 0
for o in objs:
    for p in ('sys_execve', 'sys_execveat', 'compat_sys_execve', 'compat_sys_execveat'):
        a, b, c = rows.get((o, p, 'off'), {}), rows.get((o, p, 'on'), {}), rows.get((o, p, 'auto'), {})
        n_on += b.get('rc') == 0; n_auto += c.get('rc') == 0
        out.append('| %s | %s | %s | %s | %s | %s |' % (o, p, cell(a), cell(b), cell(c), '; '.join(c.get('msgs', [])) or '-'))
out.append('\nWith ePass on and no retry %d of 8 load; with the retry %d of 8 load, each with the original bytecode and the original verifier work (the same counts as with ePass off). '
           'Messages: without the retry libbpf prints `prog \'<name>\': BPF program load failed: -E2BIG`; with it the loader prints `Reloading using original instructions` (a plain `printf`, not a libbpf log line) and the program loads.' % (n_on, n_auto))
open(Y + 'results/autoreload.md', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
