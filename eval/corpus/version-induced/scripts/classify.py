#!/usr/bin/env python3
"""python3 -I classify.py VER : classify the candidates of an old kernel (F feature missing / V verifier difference) from the old kernel's
vload level-2 log ($EVAL_RAW/version-induced/old/old_VER.jsonl) and the newer kernel's vload run on the same objects
($EVAL_RAW/version-induced/oracle/or_VER.jsonl), both made by guest/collect.py over results/list_VER.txt.
Reads results/cands_VER.tsv. Output: results/classified_VER.csv
Env: EVAL_ROOT, EVAL_RAW, EVAL_KSRC and EVAL_KVER_7_2 (the 7.2.8 selftest sources are read to tell assembly selftests from C ones)"""
import json, re, csv, sys, collections
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from msgs import fail_msg
import os, sys
def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
HERE = os.path.join(env('EVAL_ROOT'), 'corpus/version-induced')
RAW = os.path.join(env('EVAL_RAW'), 'version-induced')
ver = sys.argv[1]
# (regex on the old message, class, reason, cluster)   first match wins
RULES = [
 (r"<invalid kfunc call>|kfunc '.*' is referenced but wasn't resolved", 'F', 'kfunc missing', 'F-kfunc'),
 (r"failed to resolve CO-RE relocation", 'F', 'CO-RE field absent in the old kernel BTF', 'F-core'),
 (r"missing BPF prog type|failed to find kernel BTF type ID|no BTF-based attach target|Cannot find member .* in kernel BTF|struct_ops", 'F', 'program type / attach target / struct_ops member missing', 'F-attach'),
 (r"failed to create: -EINVAL|bpf_create_map_xattr", 'F', 'map type missing', 'F-map'),
 (r"bad map relo against .* '\.jumptables'|jumptables", 'F', 'new instruction (indirect jump gotox)', 'F-opcode'),
 (r"unknown opcode|BPF_ATOMIC uses invalid atomic opcode|BUG_", 'F', 'opcode (load-acquire/store-release or may_goto)', 'F-opcode'),
 (r"invalid may_goto", 'F', 'opcode (may_goto encoding)', 'F-opcode'),
 (r"arena", 'F', 'arena', 'F-arena'),
 (r"tracing progs cannot use bpf_timer|cannot use helper|Sleepable programs can only use|must be sleepable", 'F', 'policy (helper/timer not allowed for the program type / sleepable)', 'F-policy'),
 (r"BTF loading error", 'F', 'BTF feature (type tag / decl tag) not accepted by the old kernel', 'F-btf'),
 (r"Possibly NULL pointer passed to trusted", 'F', 'kfunc argument typing (trusted pointers)', 'F-argtag'),
 (r"doesn't have field at offset|cannot access ptr member|invalid bpf_context access|variable ctx access", 'F', 'kernel struct / ctx layout or ctx policy', 'F-layout'),
 (r"doesn't return scalar", 'V', 'global function returning void/non-scalar', 'V-global-ret'),
 (r"unsupported set of tags|Caller passes invalid args", 'F', 'global-function argument tags', 'F-argtag'),
 (r"private_stack|combined stack size", 'F', 'private stack / stack accounting feature', 'F-feature'),
 (r"preemption disabled|cannot overwrite referenced dynptr|nested rcu read lock", 'F', 'sync/dynptr rule of a newer feature', 'F-feature'),
 (r"function calls are not allowed while holding a lock", 'F', 'call under lock (newer kfunc/list API)', 'F-feature'),
 (r"calling kernel function .* is not allowed", 'F', 'policy (kfunc not allowed for this program type)', 'F-policy'),
 (r"has no valid bpf_spin_lock|has no valid kptr|number of funcs in func_info|tail_call abusing map_ptr|bpf_rcu_read_unlock is missing", 'F', 'map special field / BTF func_info / tail-call-in-callback / rcu feature of a newer kernel', 'F-feature'),
 (r"type=(ptr_|scalar|mem|mem_or_null|ptr) expected=|must have zero offset when passed to release|reference type\('UNKNOWN", 'F', 'kfunc argument typing (trusted/percpu pointers)', 'F-argtag'),
 (r"math between (map_value|fp|pkt) pointer and register with unbounded min value", 'V', 'pointer + scalar with unbounded min (signed bound lost)', 'V-ptrmath-min'),
 (r"value -?\d+ makes fp pointer be out of bounds", 'V', 'fp pointer offset out of bounds', 'V-fp-bounds'),
 (r"frame pointer is read only", 'V', 'r10 write rule relaxed?', 'V-r10'),
 (r"div by zero", 'V', 'immediate division by zero rejected', 'V-divzero'),
 (r"the call stack of \d+ frames is too deep", 'V', 'call-frame limit 8 vs 16', 'V-frames'),
 (r"BPF program is too large|infinite loop detected|too many jumps|jumps is too complex|is too complex", 'V', 'complexity (insn limit / state pruning / loop detection)', 'V-complexity'),
 (r"unbounded memory access|min value is negative|max value is outside|outside of the allowed", 'V', 'bounds', 'V-bounds'),
 (r"At program exit", 'V', 'return value range', 'V-exit-range'),
 (r"!read_ok|invalid access to packet|offset is outside of the packet|invalid size of register fill|invalid write to stack", 'V', 'precision (register/stack/packet tracking)', 'V-precision'),
 (r"invalid mem access|type=map_value_or_null expected=map_value|invalid zero-sized|invalid read from stack|invalid indirect read", 'V', 'precision (scalar / null / stack)', 'V-precision'),
]
import functools
SELF=os.path.join(env('EVAL_KSRC'), 'linux-' + env('EVAL_KVER_7_2'), 'tools/testing/selftests/bpf/progs')
@functools.lru_cache(None)
def naked_progs(obj):
    # names of `__naked` functions of the selftest source (written as asm); None if the source is unavailable
    name = obj[len('st__'):-len('.bpf.o')]
    p = f'{SELF}/{name}.c'
    if not os.path.exists(p): return None
    txt = open(p, errors='replace').read()
    return set(re.findall(r'__naked\s+(?:\w+\s+\**)*?(\w+)\s*\(', txt))
def load(f):
    d = {}
    for l in open(f):
        r = json.loads(l); d[(r['path'].replace('stage_c/', ''), r['prog'])] = r
    return d
old = load(f'{RAW}/old/old_{ver}.jsonl'); orc = load(f'{RAW}/oracle/or_{ver}.jsonl')
rows = []
for r in csv.DictReader(open(f'{HERE}/results/cands_{ver}.tsv'), delimiter='\t'):
    key = (f"{r['cfg']}/{r['obj']}", r['prog'])
    o = old.get(key); c = orc.get(key)
    kind, msg = fail_msg(o) if o else ('MISSING', '')
    oracle = fail_msg(c)[0] if c else 'MISSING'
    cl, reason, cluster = '?', '', ''
    for rx, k, why, cn in RULES:
        if re.search(rx, msg):
            cl, reason, cluster = k, why, cn; break
    if cl == '?':
        cl, reason, cluster = 'loader?', 'not classified', 'U'
    # reclassified after the commit research (see results/clusters_commits.tsv): not precision differences but missing features
    if cl == 'V' and r['obj'] == 'st__test_task_local_data.bpf.o':
        cl, reason, cluster = 'F', 'BPF_UPTR (user pointer in task local storage) not supported by the old verifier', 'F-feature'
    if cl == 'V' and r['obj'] in ('st__verifier_global_ptr_args.bpf.o', 'st__verifier_global_subprogs.bpf.o') and re.search(r"mem_or_null|invalid access to memory", msg):
        cl, reason, cluster = 'F', 'global-subprog argument tags (arg:nonnull/nullable/trusted/untrusted) and lazy validation not supported by the old verifier', 'F-argtag'
    real = not r['obj'].startswith('st__')
    src = None
    if not real:
        src = naked_progs(r['obj'])
    synth = ''
    if cl == 'V' and not real:
        # selftest written in asm (verifier_*): the newer verifier proves the invalid insn dead; others stay plain selftests
        synth = 'asm-selftest' if (src is not None and (r['prog'] in src)) else 'c-selftest'
    rows.append(dict(ver=ver, cfg=r['cfg'], obj=r['obj'], prog=r['prog'], sha256=r['sha256'], origin='real' if real else 'selftest',
                     oracle_vload=oracle, old_kind=kind, old_msg=msg, cls=cl, reason=reason, cluster=cluster, synthetic=synth,
                     insns=(o['result'].split()[5] if o and len(o['result'].split()) > 5 else '')))
with open(f'{HERE}/results/classified_{ver}.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
c = collections.Counter((r['cls'], r['origin']) for r in rows)
print(ver, len(rows), dict(c))
cc = collections.Counter((r['cluster'], r['origin']) for r in rows)
for k, v in sorted(cc.items()): print('  ', k, v)
for r in rows:
    if r['cls'] == 'loader?': print('UNCLASSIFIED', r['cfg'], r['obj'], r['prog'], r['old_kind'], r['old_msg'][:150])
