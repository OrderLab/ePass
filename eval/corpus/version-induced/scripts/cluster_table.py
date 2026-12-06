#!/usr/bin/env python3
"""python3 -I scripts/cluster_table.py -> results/table_clusters.md (reads results/version_induced_<ver>.csv and results/clusters_commits.tsv)"""
import csv, collections, os, sys
def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
X = os.path.join(env('EVAL_ROOT'), 'corpus/version-induced')
def rows(n): return list(csv.DictReader(open(f'{X}/results/version_induced_{n}.csv')))
R = {'6.12': rows('6.12'), '6.6': rows('6.6')}
def dp(rs): return len({(r['sha256'], r['prog']) for r in rs})
def cell(rs): return f'{len(rs)} / {dp(rs)}' if rs else '0'
o = ['# Clusters of V programs, mechanism and the upstream change that makes them pass', '',
     'Counts: instances / distinct programs, kept apart for real programs, synthetic witnesses (asm verifier selftests) and other selftests (C); never added. Cluster = mechanism read from the old kernel\'s failing message, the `mark_precise` chain, the source of the program and the upstream commit. Commit hashes, titles, dates and first releases were read from the upstream history (a bare mainline clone, `scripts/firstrel.sh`) and re-checked by `scripts/verify_research.py` (0 unknown hashes). The research itself (reading commit messages, selftest history, grep of the three kernel sources) is in `results/clusters_commits.tsv`, with a confidence per row. **No kernel was built or bisected: "makes the program pass" is an inference from the commit message, the selftest that was added with it and the code present in the 7.2.8 tree and absent from the old tree.**',
     '', 'Important caveat found by the research: the 6.12.120 source contains the code of several 2025/2026 mainline commits (5dbb19b16ac4, 00bf8d0c6c9b, f41345f47fb2, fbc7aef517d8, af9e89d8dd39, 4639eb9e30ab, bffacdb80b93, c845894ebd6f), i.e. stable backports; the stable-branch commit hashes were not looked up (checked by matching code, e.g. `maybe_fork_scalars` has 3 hits in 6.12.120 and none in 6.6.163). For the 6.6-only clusters the fix is therefore not always a v6.7..v6.12 mainline commit; the table says where it is a backport. A cluster whose programs 6.12.120 still rejects is, by definition, not fixed in 6.12.120.',
     'Reclassified after the research (moved from V to F in the tables): `test_task_local_data` (BPF_UPTR support, `99dde42e3749`, v6.13) and the 6.6 `verifier_global_*` programs (global-subprogram argument tags and lazy validation, `94e1c70a3452` v6.8 and following; `__arg_untrusted` `182f7df70419` v6.17): features, not precision.', '']
for ver in ('6.12', '6.6'):
    V = [r for r in R[ver] if r['cls'] == 'V']
    o += [f'## Kernel {ver}: V clusters', '', '| cluster | mechanism | real programs | synthetic witnesses | other selftests (C) | upstream commit(s) (first release) |', '|---|---|---|---|---|---|']
    g = collections.defaultdict(list)
    for r in V: g[r['cluster_id']].append(r)
    for k, v in sorted(g.items(), key=lambda x: -len(x[1])):
        lab = collections.Counter(r['cluster'] for r in v).most_common(1)[0][0]
        cm = collections.Counter(r['upstream_commit'] for r in v if r['upstream_commit'])
        o.append(f"| {k} | {lab} | {cell([r for r in v if r['kind']=='real'])} | {cell([r for r in v if r['kind']=='synthetic'])} | {cell([r for r in v if r['kind']=='selftest-C'])} | " + '<br>'.join(f'{c} (x{n})' for c, n in cm.most_common()) + ' |')
    o.append('')
o += ['## Commit evidence per cluster (verbatim from `results/clusters_commits.tsv`)', '',
      'Columns: research id and scope; commit; first release (git, `firstrel.sh`); selftest commit; was a real program the motivation (quoted from the commit message); in the old kernel (how checked); confidence.', '',
      '| id / scope | commit | first release | selftest commit | motivated by a real program? | in the old kernel? | confidence |', '|---|---|---|---|---|---|---|']
def esc(t, n=260): return t.replace('|', '/').replace('\n', ' ')[:n]
for r in csv.DictReader(open(f'{X}/results/clusters_commits.tsv'), delimiter='\t'):
    o.append(f"| {esc(r['cluster_id'], 200)} | {esc(r['commit_hash'] + ' ' + r['commit_title'], 330)} | {esc(r['first_release'], 90)} | {esc(r['selftest_commit'], 170)} | {esc(r['motivated_by_real_program'], 230)} | {esc(r['in_old_kernel'], 200)} | {esc(r['confidence'], 40)} |")
o += ['', 'Not identified (no evidence): `bcc__ksnoop:kprobe_return` (6.6), `epbt__test_asm_easy` (6.6, 1,000,001 instructions), `epbt__simple_product` at gcc -O1 (6.6). Weak links: 4b, 5b, 5c, 11 (code inspection only), 12e (-O0 bcc programs, inferred from a 60-line log tail), 16d, 16e.', '']
open(f'{X}/results/table_clusters.md', 'w').write('\n'.join(o))
print('ok')
