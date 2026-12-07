#!/usr/bin/env python3
"""Build results/classification.csv from the raw runs.
Inputs (all under $PREVAIL_RESULTS): enum_ref.csv, raw/ref.jsonl (stock CLI), raw/ref.pv_fair.jsonl (own driver, aliases normalised, all groups),
raw/ref.pv_fair_probe.jsonl (probe on FAILs), helper_unavailable.json; also inputs/program_types.csv (corpus and program type per program)
and the helper list of the 6.12 kernel artifacts ($EVAL_KART/6.12/helpers.txt).
Rules are mechanical and documented in REPORT section 'Classification rules'; they use only PREVAIL's message, the failing instruction,
the register type in PREVAIL's pre-state, the program type and the path-sensitivity probe verdict."""
import json, csv, re, collections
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
R = PREVAIL_RESULTS
mw = {(r['obj'], r['prog']): r for r in csv.DictReader(open(os.path.join(env('EVAL_ROOT'), 'prevail', 'inputs', 'program_types.csv')))}
hn = {}
for _l in open(os.path.join(env('EVAL_KART'), '6.12', 'helpers.txt')):
    if not _l.startswith('#'):
        _i, _n = _l.split()
        hn[_i] = _n[4:] if _n.startswith('bpf_') else _n
hu = json.load(open(R + 'helper_unavailable.json'))
cli = {(d['obj'], d['prog']): d for d in map(json.loads, open(R + 'raw/ref.jsonl'))}
fair = {(d['obj'], d['prog']): d for d in map(json.loads, open(R + 'raw/ref.pv_fair.jsonl'))}
probe = {(d['obj'], d['prog']): d for d in map(json.loads, open(R + 'raw/ref.pv_fair_probe.jsonl'))}
enum = list(csv.DictReader(open(R + 'enum_ref.csv')))

def cli_outcome(c):
    o = c['stdout'] + c['stderr']
    if c['timeout']: return 'timeout'
    if o.startswith('PASS'): return 'PASS'
    if o.startswith('FAIL'): return 'FAIL'
    return 'not-attempted'

def not_attempted(d):
    ph, n = d['phase'], d['note']
    if ph == 'load':
        if 'Unresolved symbols' in n: return 'load: unresolved extern symbol (kfunc / ksym / global var or func relocation)'
        if 'BTF map metadata' in n: return 'load: BTF map metadata (values) unsupported'
        if 'jumps into function' in n: return 'load: jump into another function'
        return 'load: other ' + n[:50]
    if ph == 'unmarshal':
        if '0xe5' in n: return 'insn: may_goto (BPF_JCOND 0xe5)'
        if 'op 0xbf' in n: return 'insn: addr_space_cast (arena)'
        if 'target r10' in n: return 'insn: write to r10 (in a branch Linux proves dead)'
        if 'unsupported immediate' in n or '0xcb' in n or '0xd3' in n: return 'insn: load-acquire / store-release atomics'
        return 'insn: other ' + n[:50]
    if ph == 'cfg':
        if 'helper function is unavailable' in n:
            return 'helper: unsupported helper (%s)' % hn.get(hu.get(d['obj'] + '/' + d['prog'], '?'), '?') if True else ''
        if 'callback bodies' in n: return 'helper: callback-taking helper (%s)' % re.search(r'analyzed: (\w+)', n).group(1)
        if 'helper argument type' in n: return 'helper: argument type unavailable (%s)' % re.search(r'platform: (\w+)', n).group(1)
        if 'Pointer argument not followed' in n: return 'helper: pointer arg without size'
        if 'kfunc prototype' in n: return 'kfunc: no prototype in PREVAIL table'
        if 'tail call not allowed' in n: return 'limit: tail call with caller stack >= 256 B'
        if 'sleepable program' in n: return 'platform: map type not allowed in sleepable program'
        if 'conformance group' in n: return 'insn: conformance group not enabled (packet/callx)'
        if 'too many' in n: return 'limit: call depth / inlined calls'
        return 'cfg: other ' + n[:60]
    return 'other ' + ph + ' ' + n[:50]

def reg_type(e):
    m = re.search(r'\br(\d+)\.type', e['msg'])
    if not m: return None
    r = m.group(1)
    mm = re.search(r'\br%s\.type=(\w+)' % r, e['pre'])
    if mm: return mm.group(1)
    mm = re.search(r'\br%s\.type in \{([^}]*)\}' % r, e['pre'])
    return 'in{' + mm.group(1) + '}' if mm else 'unknown'

TRACING = {'tracing', 'kprobe', 'raw_tracepoint', 'struct_ops', 'ext', 'tracepoint', 'lsm', 'perf_event', 'raw_tracepoint_writable'}
def fail_class(d, p):
    e = d['errors'][0]; msg, ins = e['msg'], e['ins']
    pr = (p or {}).get('probe') or {}
    pe = pr.get('pe', {}).get('verdict', '?')
    # Is the FIRST error of PREVAIL's joined run absent from the path-enumeration run's error labels?  Then that failure is merge-induced
    # even if the path-sensitive run still rejects the program for some other (platform) reason.
    first_label = e['at']
    pe_labels = {x.split(':')[0] if x.count(':') and False else x.rsplit(': ', 1)[0].split(': ')[0] for x in pr.get('pe', {}).get('errs', [])}
    pe_labels = set(re.match(r'^([^ ]+?): ', x).group(1) for x in pr.get('pe', {}).get('errs', []) if re.match(r'^([^ ]+?): ', x))
    merge_induced = (pe == 'accept') or (pe == 'reject' and first_label not in pe_labels and len(pr.get('pe', {}).get('errs', [])) < 20)
    if merge_induced:
        if pr.get('acyclic'):
            cs = pr.get('culprits', [])
            return 'precision', 'join (path-sensitive run %s; merge at %s)' % ('accepts' if pe == 'accept' else 'rejects only elsewhere', ','.join(c['join'] for c in cs[:3]) if cs else '?')
        return 'precision', 'loop (path enumeration %s; widening/narrowing loses fact)' % ('accepts' if pe == 'accept' else 'rejects only elsewhere')
    t = reg_type(e)
    if 'Invalid type' in msg:
        if 'call_builtin:-100' in ins: return 'platform', 'extern/kfunc call without prototype'
        if ins == 'exit': return 'platform', 'pointer returned from program (Linux privileged leak / struct_ops)'
        if t == 'alloc_mem': return 'platform', 'arithmetic/deref on ringbuf (alloc_mem) pointer'
        if t == 'socket' or t == 'btf_id': return 'platform', 'socket/BTF pointer argument not modelled'
        if t == 'number':
            if d['type'] in TRACING: return 'platform', 'dereference of kernel (BTF) pointer / unmodelled pointer source (scalar in PREVAIL)'
            return 'platform?', 'scalar used as pointer (pointer from unmodelled source) in ' + d['type']
        return 'platform?', 'Invalid type, reg type ' + str(t)
    if 'Stack content is not numeric' in msg or 'Illegal map update' in msg:
        return 'policy', 'uninitialised or pointer-bearing stack read/passed to helper (Linux allows when privileged)'
    if 'Cannot subtract pointers' in msg or 'Cannot compare values of different types' in msg:
        return 'policy', 'pointer comparison/subtraction across regions (privileged in Linux)'
    if 'Only numbers can be stored' in msg: return 'policy', 'pointer spilled to externally visible memory'
    if 'map type' in msg and 'not allowed' in msg: return 'platform', 'map type / helper compatibility table'
    if 'Map key size is not singleton' in msg: return 'platform?', 'map identity not singleton at helper call'
    if 'Context is read-only' in msg: return 'platform', 'context write forbidden by PREVAIL type table'
    if any(k in msg for k in ('Upper bound', 'Lower bound', 'Possible null', 'Invalid size', 'possibly null', 'Invalid return value')):
        if 'meta_offset' in msg or 'packet_size' in msg: return 'domain', 'packet pointer/meta_offset bound not derived'
        if pe == 'reject': return 'domain', 'bounds/nullness fact not derived (no merge/loop explanation)'
        return 'domain', 'bounds/nullness fact not derived; path enumeration inconclusive (%s)' % pe
    return 'other', msg[:60]

rows = []
for r in enum:
    k = (r['obj'], r['prog']); m = mw[k]; f = fair[k]
    st = 'ok' if f['phase'] == 'analyze' else 'na'
    row = dict(obj=r['obj'], prog=r['prog'], corpus=m['corpus'], family='selftest' if m['corpus'] == 'st' else 'application',
               libbpf_type=m['prog_type'], section=r['section'], cli=cli_outcome(cli[k]), prevail_type=f['type'], ninsn=f['ninsn'],
               fair='NOT-ATTEMPTED' if st == 'na' else f['status'])
    if st == 'na':
        row['reason'] = not_attempted(f); row['class'] = ''; row['mech'] = ''
    elif f['status'] == 'FAIL':
        c, mch = fail_class(f, probe.get(k)); row['class'] = c; row['mech'] = mch; row['reason'] = ''
        e = f['errors'][0]; row['err'] = e['msg'][:90]; row['ins'] = e['ins']
        pr = (probe.get(k) or {}).get('probe') or {}
        row['pe'] = pr.get('pe', {}).get('verdict', ''); row['acyclic'] = pr.get('acyclic', '')
    else:
        row['class'] = ''; row['mech'] = ''; row['reason'] = ''
    rows.append(row)
cols = ['obj', 'prog', 'corpus', 'family', 'libbpf_type', 'section', 'prevail_type', 'ninsn', 'cli', 'fair', 'reason', 'class', 'mech', 'err', 'ins', 'pe', 'acyclic']
with open(R + 'classification.csv', 'w', newline='') as fh:
    w = csv.DictWriter(fh, fieldnames=cols); w.writeheader()
    for r in rows: w.writerow({c: r.get(c, '') for c in cols})
print(len(rows))
