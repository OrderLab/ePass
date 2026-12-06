#!/usr/bin/env python3
"""For programs whose cfg build failed with 'helper function is unavailable', find the helper id (call:N) via prevail --asm."""
import json, re, subprocess, collections, tempfile
import os, sys
def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
# PREVAIL_WORK: scratch for the PREVAIL build and the raw runs; PREVAIL_RESULTS: where runs write and summaries read
PREVAIL_WORK = os.environ.get('PREVAIL_WORK') or os.path.join(env('EVAL_WORK'), 'prevail')
PREVAIL_RESULTS = (os.environ.get('PREVAIL_RESULTS') or os.path.join(PREVAIL_WORK, 'results')) + '/'
PREVAIL = os.environ.get('EVAL_PREVAIL') or os.path.join(env('EVAL_TOOLS'), 'bin', 'prevail')
PVCHECK = os.environ.get('EVAL_PVCHECK') or os.path.join(env('EVAL_TOOLS'), 'bin', 'pvcheck')
OBJ = os.environ.get('PREVAIL_OBJS') or os.path.join(env('EVAL_OBJS'), 'ref')   # reference build of the corpus (7.2.8 set)
rows = [json.loads(l) for l in open(PREVAIL_RESULTS + 'raw/ref.pv_fair.jsonl')]
out = {}
os.makedirs(PREVAIL_WORK + '/logs', exist_ok=True)
tmpd = tempfile.mkdtemp(prefix='hh', dir=PREVAIL_WORK + '/logs')
for d in rows:
    if d['phase'] == 'cfg' and 'helper function is unavailable' in d['note']:
        m = re.search(r'\(at (\d+)', d['note']); n = int(m.group(1))
        asm = os.path.join(tmpd, 'x.asm')
        subprocess.run([PREVAIL, '--asm', asm, '-q', os.path.join(OBJ, d['obj']), d['section'], d['prog']], capture_output=True)
        for l in open(asm):
            mm = re.match(r'\s*(\d+):\s+(.*)', l)
            if mm and int(mm.group(1)) == n:
                c = re.search(r'call:(-?\d+)', mm.group(2)); out[(d['obj'], d['prog'])] = c.group(1) if c else mm.group(2)
                break
json.dump({f'{k[0]}/{k[1]}': v for k, v in out.items()}, open(PREVAIL_RESULTS + 'helper_unavailable.json', 'w'))
c = collections.Counter(out.values())
print(len(out), c.most_common(40))
