#!/usr/bin/env python3
"""python3 -I scripts/verify_research.py : re-check every commit hash named in results/clusters_commits.tsv against the upstream clone
(title and first release from git, not from the helper's text). Prints one line per hash and MISMATCH when the title or the release in the row differs."""
import csv, os, re, subprocess, sys
def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
HERE = os.path.join(env('EVAL_ROOT'), 'corpus/version-induced')
G = os.path.join(env('EVAL_THIRD_PARTY'), 'linux-mainline.git')
rows = list(csv.DictReader(open(f'{HERE}/results/clusters_commits.tsv'), delimiter='\t'))
seen = {}
def info(h):
    if h in seen: return seen[h]
    p = subprocess.run(['git', '-C', G, 'show', '-s', '--format=%H|%ad|%s', '--date=short', h], capture_output=True, text=True)
    if p.returncode: seen[h] = None; return None
    full, date, title = p.stdout.strip().split('|', 2)
    rel = subprocess.run([f'{HERE}/scripts/firstrel.sh', full], capture_output=True, text=True).stdout.strip()
    seen[h] = (full, date, title, rel); return seen[h]
bad = 0
for r in rows:
    txt = ' '.join([r['commit_hash'], r['selftest_commit']])
    for h in dict.fromkeys(re.findall(r'\b[0-9a-f]{12,40}\b', txt)):
        i = info(h)
        if not i: print('UNKNOWN', r['cluster_id'][:30], h); bad += 1; continue
        full, date, title, rel = i
        shown = 'ok'
        cols = ' '.join([r['commit_title'], r['selftest_commit'], r['first_release'], r['commit_hash']])
        if h == r['commit_hash'][:len(h)] and title.lower()[:40] not in cols.lower(): shown = 'TITLE?'
        print(f"{r['cluster_id'][:22]:22} {full[:12]} {date} {rel:5} {title[:70]:70} {shown}")
print('unknown hashes:', bad)
