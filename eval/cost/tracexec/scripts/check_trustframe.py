#!/usr/bin/env python3
"""Compare ePass's trusted frame extent (gopt trustframe) with the verifier's complete stack depth of the same program (original object, loads on 6.12.120).
verifier depth per function = round8(extent) + 24 for every function that calls bpf_loop (the verifier inlines bpf_loop and adds 3 slots), so expected = round8(ePass) + 24*has_bpf_loop."""
import glob, os, re, subprocess, struct, sys, collections
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
Y = os.path.normpath(os.path.join(HERE, '..')) + '/'    # cost/tracexec: results/ and scripts/ live here
X = (os.environ.get('EVAL_COST_WORK') or os.path.join(os.environ.get('EVAL_RAW') or sys.exit('EVAL_RAW is not set; run: . eval/env.sh'), 'cost')) + '/tracexec/'   # raw inputs (large, not committed)

EPT = os.environ.get('EPASS_TOOL') or sys.exit('EPASS_TOOL is not set; run: . eval/env.sh')
rows = []
bad = []
for d in sorted(glob.glob(X + 'results/trustframe_check/*/')):
    lab = os.path.basename(d.rstrip('/'))
    for p in ('sys_execve', 'sys_execveat', 'compat_sys_execve', 'compat_sys_execveat'):
        f = d + 'tracexec_system.bpf.o__%s.in.bin' % p
        if not os.path.exists(f): continue
        b = open(f, 'rb').read()
        dump = d + p + '.dump'
        with open(dump, 'w') as o:
            for i in range(0, len(b), 8): o.write('%d\n' % struct.unpack('<Q', b[i:i + 8])[0])
            o.write('\n')
        txt = subprocess.run([EPT, 'read', '--gopt', 'verbose=3,trustframe', '--popt', '!stack_promote', dump], capture_output=True, text=True).stderr
        fr = [(int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))) for m in re.finditer(r'epass: function (\d+) \(slots (\d+)\.\.(\d+)\):.*frame (\d+) ->', txt)]
        asm = subprocess.run([EPT, 'print', dump], capture_output=True, text=True).stdout.splitlines()
        depth = [int(x) for x in open(d + p + '.depth').read().split('depth')[-1].strip().split('+')]
        if len(fr) != len(depth):
            bad.append((lab, p, 'function count %d vs %d' % (len(fr), len(depth)))); continue
        for (k, a, e, ext), dep in zip(fr, depth):
            has_loop = any(re.search(r'call 181\b', ln) and a <= int(ln.split(':')[0]) < e for ln in asm if ':' in ln and ln.split(':')[0].strip().isdigit())
            exp = (ext + 7) // 8 * 8 + (24 if has_loop else 0)
            rows.append((lab, p, k, ext, has_loop, exp, dep))
            if dep > exp: bad.append((lab, p, 'func %d: verifier depth %d > ePass extent %d (+24 for bpf_loop = %d)' % (k, dep, ext, exp)))
n = len(rows); eq = sum(1 for r in rows if r[5] == r[6]); lt = sum(1 for r in rows if r[5] > r[6])
out = ['# Cross-check of the `trustframe` assumption against the verifier\'s own stack depth\n',
       'For the objects that load on 6.12.120 (8 release objects, all 4 big programs each): ePass\'s trusted frame extent of every function (`epasstool read --gopt trustframe`: the lowest frame address the function touches or forms) against the stack depth the verifier reports for the complete verification of the *original* object (log line `stack depth a+b+...`). '
       'The verifier\'s number includes 24 bytes for every function that calls `bpf_loop` (it inlines the helper), so the expected value is round8(extent) + 24 per such function.\n',
       'functions compared: %d; verifier depth == expected: %d; verifier depth smaller than expected: %d (ePass over-estimates, harmless); **verifier depth larger than expected (a callee reaches below the frame addresses its caller forms): %d**.\n' % (n, eq, lt, len(bad)),
       'counts by object: ' + ', '.join('%s %d' % (k, v) for k, v in sorted(collections.Counter(r[0] for r in rows).items())) + '\n']
if bad: out.append('violations / mismatches:\n' + '\n'.join('* %s %s %s' % x for x in bad))
else: out.append('No function violates the assumption in this set.')
open(Y + 'results/trustframe_check.md', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out[2:]))
