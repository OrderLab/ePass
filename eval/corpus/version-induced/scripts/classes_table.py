#!/usr/bin/env python3
"""python3 -I classes_table.py : results/table_classes.md from results/version_induced_<ver>.csv
(F = feature missing, V = verifier difference; V split into real programs, synthetic witnesses and other selftests)."""
import csv, collections, os, sys
def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
X = os.path.join(env('EVAL_ROOT'), 'corpus/version-induced')
def rows(n): return list(csv.DictReader(open(f'{X}/results/version_induced_{n}.csv')))
R = {'6.12': rows('6.12'), '6.6': rows('6.6')}
def progs(rs): return len({(r['sha256'], r['prog']) for r in rs})
def cell(rs): return f'{len(rs)} / {progs(rs)}' if rs else '0'
# ---------------- table_classes.md
o = ['# Classes of programs that 7.2.8 accepts and the older kernel rejects',
     '', 'Each cell: instances / distinct programs (an instance is an object of one of the 16 compiler configurations; a distinct program is a distinct (object hash, program name)).',
     'F = feature missing (kfunc, helper, program type, attach target, opcode, CO-RE field, map type, or a policy of the old kernel); V = verifier difference on the same feature set.',
     'Real programs = the real-tool sets (bcc, xdp-tools, xdp-tutorial, libbpf-bootstrap, ePass tests; also scx); selftests = kernel selftests (`st__`).',
     '**V is split in three and the three are never added**: real programs; synthetic witnesses (verifier selftests written in assembly, `st__verifier_*`, where an invalid instruction sits on a path the newer verifier proves dead); other selftests (written in C).',
     'Sources: `results/classified_<ver>.csv` (classification by the old kernel\'s level-2 log), `results/version_induced_6.12.csv`, `_6.6.csv`. Measured on: the old kernel named in the heading (6.12.120 / 6.6.163 guests) and 7.2.8 (oracle).', '']
for ver in ('6.12', '6.6'):
    rs = R[ver]
    o += [f'## Kernel {ver}', '', f'Candidate programs: {len(rs)} instances ({progs(rs)} distinct programs): the reference-set list plus the real-tool objects of the 15 other configurations.', '',
          '| class | real programs | synthetic witnesses | other selftests (C) |', '|---|---|---|---|']
    F = [r for r in rs if r['cls'] == 'F']; V = [r for r in rs if r['cls'] == 'V']
    o.append(f"| F feature missing | {cell([r for r in F if r['kind']=='real'])} | n/a | {cell([r for r in F if r['kind']!='real'])} (all selftests) |")
    o.append(f"| V verifier difference | {cell([r for r in V if r['kind']=='real'])} | {cell([r for r in V if r['kind']=='synthetic'])} | {cell([r for r in V if r['kind']=='selftest-C'])} |")
    o += ['', f'### F by reason ({ver})', '', '| reason | real programs | selftests | liftable by a compiler in principle (flag only, not implemented) |', '|---|---|---|---|']
    byr = collections.defaultdict(list)
    for r in F: byr[r['reason']].append(r)
    for k, v in sorted(byr.items(), key=lambda x: -len(x[1])):
        lift = collections.Counter(r['liftable'] for r in v if r['liftable'])
        o.append(f"| {k} | {cell([r for r in v if r['kind']=='real'])} | {cell([r for r in v if r['kind']!='real'])} | {'; '.join(f'{a}: {b}' for a, b in lift.items())} |")
    o += ['', f'### V by cluster ({ver})', '', '| cluster | mechanism | real programs | synthetic witnesses | other selftests (C) |', '|---|---|---|---|---|']
    byc = collections.defaultdict(list)
    for r in V: byc[r['cluster_id']].append(r)
    for k, v in sorted(byc.items(), key=lambda x: -len(x[1])):
        lab = collections.Counter(r['cluster'] for r in v).most_common(1)[0][0]
        o.append(f"| {k} | {lab} | {cell([r for r in v if r['kind']=='real'])} | {cell([r for r in v if r['kind']=='synthetic'])} | {cell([r for r in v if r['kind']=='selftest-C'])} |")
    # real programs by config
    o += ['', f'### Real programs, V and F, per compiler configuration ({ver}; instances)', '', '| configuration | V real | F real |', '|---|---|---|']
    cc = collections.defaultdict(lambda: [0, 0])
    for r in rs:
        if r['kind'] == 'real': cc[r['cfg']][0 if r['cls'] == 'V' else 1] += 1
    for k in sorted(cc): o.append(f'| {k} | {cc[k][0]} | {cc[k][1]} |')
    o.append('')
open(f'{X}/results/table_classes.md', 'w').write('\n'.join(o))
