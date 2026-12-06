#!/usr/bin/env python3
"""Build the 6.12 evaluation sets of the search runs (TSV: id, set, objpath-relative-to-objs, prog, ptype, insns, note, [reference object]).
 usage: make-sets.py cx        -> sets/cx.tsv        complexity rejections of the compiler matrix + groups of distinct bytecodes
        make-sets.py bcf100    -> sets/bcf100.tsv    100 most expensive accepted BCF programs (6.12 control insns) that ePass compiles
        make-sets.py ref100    -> sets/ref100.tsv    100 most expensive accepted programs of the known-good set that ePass compiles
The committed sets/ are the result of this script on the original runs; this script needs the outputs of other parts of eval/ (set EVAL_COST_INPUTS to a
directory with these files, each a link to the output of the named part):
  rejected.csv      rejection table of the compiler matrix on 6.12 (corpus/matrix)
  known_good.txt    known-good list of the compiler matrix on 6.12 (corpus/matrix; lines obj.bpf.o/prog)
  cmp_bcf.csv       BCF run with the repair/search pipeline against the control loader (columns obj, prog, base_verdict, base_insns, epass_outcome)
  bcf_programs.csv  BCF verdicts on 6.12 (columns obj, prog, prog_type, verdict, insns)
  cmp_ref.csv       the same comparison for the known-good set
  ref_stock.csv     veristat csv of the known-good set (file_name, prog_name, prog_type)
Objects are copied into $EVAL_OBJS/cost/<set-relative path> (compiler matrix trees: $EVAL_OBJS/<configuration>/<object>; BCF: $EVAL_BCF_OBJS or
$EVAL_OBJS/bcf; reference build: $EVAL_OBJS/ref). The `old` sets (the original evaluation's programs) are not generated here.
"""
import csv, os, sys, shutil, collections
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'lib'))
from elfprogs import prog_funcs
def env(name):
    v = os.environ.get(name)
    if not v: sys.exit(f'{name} is not set; run: . eval/env.sh (and set EVAL_COST_INPUTS, see the docstring)')
    return v
S = os.path.normpath(os.path.join(HERE, '..'))      # cost/search
INP = env('EVAL_COST_INPUTS')
OBJS = env('EVAL_OBJS')
COSTOBJS = os.environ.get('EVAL_COST_OBJS') or os.path.join(OBJS, 'cost')
BCFOBJS = os.environ.get('EVAL_BCF_OBJS') or os.path.join(OBJS, 'bcf')
def rows(p): return list(csv.DictReader(open(p)))
def cp(src, rel):
    dst = f'{COSTOBJS}/{rel}'
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if not os.path.exists(dst): shutil.copy2(src, dst)
def bytehash(path, prog):
    f = prog_funcs(path)
    key = [(n, v['sha1']) for n, v in sorted(f.items()) if n == prog or v['section'] == '.text']
    return hash(tuple(key))
def write(name, out, groups=None):
    with open(f'{S}/sets/{name}.tsv', 'w') as f:
        for t in out: f.write('\t'.join(str(x) for x in t) + '\n')
    if groups is not None:
        with open(f'{S}/sets/{name}_groups.tsv', 'w') as f:
            for k, v in groups.items(): f.write(f'{k}\t{v}\n')
        with open(f'{S}/sets/{name}u.tsv', 'w') as f:
            for t in out:
                if groups[t[0]] == t[0]: f.write('\t'.join(str(x) for x in t) + '\n')
    print(name, len(out), 'rows', (len(set(groups.values())) if groups else ''), 'distinct')
what = sys.argv[1]
if what == 'cx':
    rej = rows(f'{INP}/rejected.csv')
    cx = [r for r in rej if r['status'] == 'reject' and (r['cluster'] == 'K11' or any(k in r['msg'] for k in ('too large', '8193 jumps', 'too complex')))]
    kg = {tuple(l.strip().split('/', 1)) for l in open(f'{INP}/known_good.txt')}
    out, groups, seen = [], {}, {}
    for i, r in enumerate(cx):
        rel = f"cx/{r['cfg']}/{r['obj']}"
        cp(f"{OBJS}/{r['cfg']}/{r['obj']}", rel)
        id_ = f'cx{i:02d}'
        refobj = f"ref/{r['obj']}" if (r['obj'], r['prog']) in kg else ''
        if refobj: cp(f"{OBJS}/ref/{r['obj']}", refobj)
        out.append((id_, 'cx', rel, r['prog'], r['prog_type'], r['insns'], f"{r['cfg']}: {r['msg'][:60]}", refobj))
        h = (r['prog'], r['insns'], bytehash(f"{COSTOBJS}/{rel}", r['prog']))
        groups[id_] = seen.setdefault(h, id_)
    write('cx', out, groups)
elif what == 'bcf100':
    cmp_ = rows(f'{INP}/cmp_bcf.csv')
    bp = {(r['obj'], r['prog']): r for r in rows(f'{INP}/bcf_programs.csv')}
    ok = [r for r in cmp_ if r['base_verdict'] == 'success' and r['epass_outcome'] == 'compiled']
    ok.sort(key=lambda r: -int(r['base_insns']))
    out, groups, seen = [], {}, {}
    for i, r in enumerate(ok[:100]):
        rel = f"bcf/{r['obj']}"
        cp(f"{BCFOBJS}/{r['obj']}", rel)
        id_ = f'bcf{i:03d}'
        out.append((id_, 'bcf100', rel, r['prog'], bp[(r['obj'], r['prog'])]['prog_type'], r['base_insns'], ''))
        h = (r['prog'], r['base_insns'], bytehash(f"{COSTOBJS}/{rel}", r['prog']))
        groups[id_] = seen.setdefault(h, id_)
    write('bcf100', out, groups)
elif what == 'ref100':
    # The search driver of these runs could not search programs with bpf-to-bpf calls or callbacks (candidates: unsupported), nor load
    # struct_ops as plain programs: walk down the cost list and skip those, keep the full list as ref100all.
    from elfprogs import has_bpf_calls
    cmp_ = rows(f'{INP}/cmp_ref.csv')
    qs = {(r['file_name'], r['prog_name']): r for r in rows(f'{INP}/ref_stock.csv')}
    ok = [r for r in cmp_ if r['base_verdict'] == 'success' and r['epass_outcome'] == 'compiled']
    ok.sort(key=lambda r: -int(r['base_insns']))
    allr, out = [], []
    for r in ok:
        pt = qs[(r['obj'], r['prog'])]['prog_type']
        rel = f"ref/{r['obj']}"
        cp(f"{OBJS}/ref/{r['obj']}", rel)
        calls = has_bpf_calls(f"{COSTOBJS}/{rel}", r['prog'])
        row = (r['obj'], r['prog'], pt, r['base_insns'], calls)
        if len(allr) < 100: allr.append(row)
        if not calls and pt != 'struct_ops' and len(out) < 100:
            out.append((f'ref{len(out):03d}', 'ref100', rel, r['prog'], pt, r['base_insns'], ''))
    write('ref100', out)
    with open(f'{S}/sets/ref100all.tsv', 'w') as f:
        for i, (o, p, pt, ins, calls) in enumerate(allr): f.write(f'refall{i:03d}\tref100all\tref/{o}\t{p}\t{pt}\t{ins}\t{"calls/callbacks" if calls else ("struct_ops" if pt == "struct_ops" else "")}\n')
    print('top-100 by cost: with calls/callbacks', sum(1 for x in allr if x[4]), 'struct_ops', sum(1 for x in allr if x[2] == 'struct_ops'), '; cost of the 100th searchable program:', out[-1][5])
