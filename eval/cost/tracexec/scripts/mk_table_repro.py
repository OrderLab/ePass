#!/usr/bin/env python3
import sys, collections
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
Y = os.path.normpath(os.path.join(HERE, '..')) + '/'    # cost/tracexec: results/ and scripts/ live here
X = (os.environ.get('EVAL_COST_WORK') or os.path.join(os.environ.get('EVAL_RAW') or sys.exit('EVAL_RAW is not set; run: . eval/env.sh'), 'cost')) + '/tracexec/'   # raw inputs (large, not committed)
sys.path.insert(0, HERE)
import parse_raw
R = X + 'results/raw/'
files = {
 'g612d': [R+'step1.g612d.stock.txt', R+'step2.de25344.g612d.stock.txt'],
 'g66b':  [R+'step1.g66b.stock.txt',  R+'step2.de25344.g66b.stock.txt'],
 'g6666': [R+'step1.g6666.stock.txt'],
 'g6663': [R+'step2.g6663.stock.txt'],
 'g6670': [R+'step2.g6670.stock.txt'],
}
kern = {'g612d': '6.12.120', 'g66b': '6.6.163', 'g6666': '6.6.66', 'g6663': '6.6.63', 'g6670': '6.6.70'}
data = collections.defaultdict(dict)
for g, fs in files.items():
    for f in fs:
        for r in parse_raw.parse(f):
            data[(g, r['obj'])][r['prog']] = r
objs = sorted({o for (_, o) in data})
BIG = ['sys_execve', 'sys_execveat', 'compat_sys_execve', 'compat_sys_execveat']
def cell(g, o):
    p = data.get((g, o))
    if not p: return 'n/a'
    big = [p[n] for n in BIG if n in p]
    fails = [n for n, v in p.items() if v['rc'] != 0]
    mx = max(big, key=lambda v: v['processed'])
    if fails:
        return 'E2BIG (%d/%d progs; 1,000,001)' % (len(fails), len(p))
    return 'OK %s' % format(mx['processed'], ',')
commit_name = {'de25344': 'v0.8.0 (2024-10-27) de25344', 'e50de2f': 'pre-#106 (v0.13.0) e50de2f', '71dc053': 'PR #106 71dc053'}
cv = {}
out = []
out.append('# Verdicts of the unmodified tracexec BPF object (stock libbpf loader, `ytload-stock`, tracexec spawn-command rodata)\n')
out.append('Kernels (all vanilla, same config recipe, CONFIG_BPF_JIT on, unprivileged BPF off, root loader): 6.12.120 (g612d), 6.6.163 (g66b), 6.6.66 (g6666), 6.6.63 and 6.6.70 (built the same way, booted as extra guests; they bracket the backport: 6.6.63 is the last release without it, 6.6.64..6.6.69 have it, 6.6.70 has the revert). Verdict of the **heaviest of the 4 big programs** (`sys_execve`, `sys_execveat`, `compat_sys_execve`, `compat_sys_execveat`; the other 6 of 10 programs of the object always load with < 300 insns). '
           'Cell = `OK <insns processed>` (all 10 programs load) or `REJECT` (`E2BIG`, -7, `BPF program is too large. Processed 1000001 insn`: the 4 big programs fail). Processed counts are taken from `processed N insns` of the verifier log. '
           'clang = Ubuntu 26.04 packages (the Dec-2024 CI used the clang 18 of Ubuntu 24.04, 18.1.3; the experiment used 18.1.8) 17.0.6, 18.1.8, 19.1.7, 20.1.8, 21.1.8; flags exactly those of build.rs + libbpf-cargo (`-g -O2 -target bpf`, no -mcpu); `rel` = release (no `-DEBPF_DEBUG`), `debug` = with `-DEBPF_DEBUG` (what `cargo build` of a debug profile does).\n')
out.append('| tracexec commit | clang | build | 6.6.63 | 6.6.66 | 6.6.70 | 6.6.163 | 6.12.120 |')
out.append('|---|---|---|---|---|---|---|---|')
for c in ['de25344', 'e50de2f', '71dc053']:
    for v in (17, 18, 19, 20, 21):
        for m in ('rel', 'debug'):
            o = '%s_c%d_%s' % (c, v, m)
            if o not in objs: continue
            out.append('| %s | %d | %s | %s | %s | %s | %s | %s |' % (commit_name[c], v, m, cell('g6663', o), cell('g6666', o), cell('g6670', o), cell('g66b', o), cell('g612d', o)))

def mx(g, o):
    p = data.get((g, o)); return max(v['processed'] for v in p.values()) if p else None
def fm(x): return format(x, ',')
out.append('')
out.append('## What the public sources claim, what was checked, what was reproduced\n')
out.append('| claim (blog post / issues / changelogs) | checked against | reproduced here |')
out.append('|---|---|---|')
out.append('| Linux 6.6.64..6.6.69 stopped loading tracexec (E2BIG) after a backported security fix made verification more expensive; reported 2025-01-04 (issue #55, 6.6.68); reverted in 6.6.70 | issue #55 (GitHub API), `ChangeLog-6.6.64` (commit ecc2aeeaa08a, "bpf: support non-r10 register spill/fill to/from stack in precision tracking"), `ChangeLog-6.6.70` (revert 199f04528737), verifier source of the five trees (`results/backport_presence.txt`) | **yes**: all 15 release objects load on 6.6.63 and 6.6.70 (v0.8.0, clang 18: %s insns on both) and fail with E2BIG on 6.6.66 (limit reached, so the cost is at least %.0fx higher) |' % (fm(mx('g6663', 'de25344_c18_rel')), 1e6 / mx('g6663', 'de25344_c18_rel')))
out.append('| the fix came back in 6.6.140 (May 2026) together with verifier performance backports | `ChangeLog-6.6.140` (e4da60feca4d, same title; `482d548d40b0` fixes it); 6.6.163 tree contains the machinery | **the Dec-2024 release still does not load on 6.6.163**: 13 of 15 release objects fail with E2BIG; the two that load (v0.8.0 and e50de2f with clang 21) are at %s and %s insns, %.1f%% and %.1f%% below the limit (6.6.63: %s) |' % (fm(mx('g66b', 'de25344_c21_rel')), fm(mx('g66b', 'e50de2f_c21_rel')), 100 - mx('g66b', 'de25344_c21_rel') / 1e4, 100 - mx('g66b', 'e50de2f_c21_rel') / 1e4, fm(mx('g6663', 'de25344_c21_rel'))))
out.append('| with clang 20/21 the same source hit E2BIG (issue #105, 2025-09-02: 1,000,001 insns, max_states_per_insn 55, total_states 62283); bisected to LLVM 627746581b8f; clang 19 and earlier fine | issue #105 comments (llvmorg-20-init good, 20.1.0 bad); `clang --version` of the five compilers | **yes, on 6.12.120**: e50de2f (pre-fix) with clang 20 and 21 -> E2BIG (%s: max_states_per_insn 51-55, total_states 63,187, same order as the issue), clang 18/19 load at %s / %s. **Extra, not in the public account: clang 17 fails with both commits** (E2BIG) |' % ('1,000,001', fm(mx('g612d', 'e50de2f_c18_rel')), fm(mx('g612d', 'e50de2f_c19_rel'))))
out.append('| PR #106 (71dc053, merged 2025-09-04: move the use of the map-element pointer `fd_event` up in `read_send_path` so the verifier does not track the spilled pointer across the function) fixes #105 | PR/issue JSON; `git show 71dc053` | **on 6.12.120 yes** (clang 20: %s, clang 21: %s, i.e. only %.0f%% / %.0f%% below the limit; clang 18/19: %s / %s) **but not on 6.6.163** (every build, 71dc053 included, fails) and clang 17 still fails everywhere |' % (fm(mx('g612d', '71dc053_c20_rel')), fm(mx('g612d', '71dc053_c21_rel')), 100 - mx('g612d', '71dc053_c20_rel') / 1e4, 100 - mx('g612d', '71dc053_c21_rel') / 1e4, fm(mx('g612d', '71dc053_c18_rel')), fm(mx('g612d', '71dc053_c19_rel'))))
out.append('| 6.19.4/6.19.5 broke the hand-written fd-bitmap loop (`bpf_loop` + `find_next_bit`); worked around by `bpf_iter_bits` | blog text only | **not reproduced** (no 6.19 kernel was built). Note: for e50de2f / clang 21 the tuner puts its two `forget` sites in exactly that loop (`read_fds_impl`, `read_fdset_word`), see `table_repair.md` |')
out.append('')
out.append('Reading: the tool sits on the limit on every kernel with the precision-tracking change (6.6.64-69, 6.6.140+ and 6.12.120, which has it natively, `results/backport_presence.txt`): 6.12.120 processes 0.78-0.96 M instructions for the builds that load, 6.6.163 0.996-0.998 M for the only two that load, while 6.6.63/6.6.70 need 8,676-22,030 for the same objects (about 100x less). '
           'Any compiler or kernel change therefore tips it over, which is exactly the author\'s account.')
open(Y + 'results/table_repro.md', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))

# PROVENANCE_HOOK
import re as _re
for _f in ('results/table_repro.md','results/table_repair.md','results/headroom.md','results/behaviour.md','results/flips.md'):
    _p = Y + _f
    try: _t = open(_p).read()
    except OSError: continue
    if 'Provenance (applies' in _t: continue
    _a, _b = _t.split('\n', 1)
    open(_p, 'w').write(_a + '\n\n' + open(Y + 'scripts/provenance.md').read() + '\n' + _b.lstrip('\n'))
