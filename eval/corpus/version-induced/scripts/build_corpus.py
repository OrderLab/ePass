#!/usr/bin/env python3
"""python3 -I build_corpus.py : the version-induced corpus as one table per old kernel.

For every candidate classified by classify.py (results/classified_<ver>.csv) this adds
  kind          real | synthetic | selftest-C   (V rows only; F rows: real | selftest)
  cluster_id    mechanism of the verifier difference (C-MODRANGE, C-NULLREG, ...), V rows only
  cluster       one-line description of the mechanism
  liftable      for F rows: whether a compiler could in principle lift the missing feature (flag only)
  upstream_commit  the mainline commit (first release) that makes the newer verifier accept the program
and writes results/version_induced_<ver>.csv.

Counting rule used by the tables: V instances are one per (compiler configuration, object); distinct programs are distinct
(object hash, program name). The three V kinds are never added together.
The cluster rules and the commit assignment are the ones that produced the staged tables; the commit evidence is in
results/clusters_commits.tsv. Reads $EVAL_RAW/version-induced/old/old_<ver>.jsonl (the chain of a division in the failing
log decides one cluster of `bcc cpufreq`).
Env: EVAL_ROOT, EVAL_RAW
"""
import csv, collections, json, re, os, sys
def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
HERE = os.path.join(env('EVAL_ROOT'), 'corpus/version-induced')
RAW = os.path.join(env('EVAL_RAW'), 'version-induced')
FIELDS = ['ver', 'cfg', 'obj', 'prog', 'sha256', 'kind', 'cls', 'reason', 'cluster_id', 'cluster', 'old_message', 'liftable', 'oracle_vload', 'upstream_commit']
LIFT_KFUNC = {'bpf_obj_new', 'bpf_obj_drop', 'bpf_percpu_obj_new', 'bpf_percpu_obj_drop', 'bpf_list_push_front', 'bpf_list_push_back', 'bpf_rbtree_add', 'bpf_refcount_acquire', 'bpf_wq_set_callback'}
MODOBJ = ('mask', 'mem2', 'msan', 'test_spill', 'uninit1')

def cluster_of(r, chain_has_div=False):
    """(cluster_id, label) for a V row; '' for F rows"""
    if r['cls'] != 'V': return ('', '')
    o = r['obj'].replace('.bpf.o', ''); msg = r['old_msg']
    real = r['origin'] == 'real'
    if real:
        base = o.split('__', 1)[1] if '__' in o else o
        if base in MODOBJ and re.search(r'unbounded min value|makes fp pointer be out of bounds', msg): return ('C-MODRANGE', 'BPF_MOD/BPF_DIV result range not tracked (x % N used as an index)')
        if base == 'cpufreq' and chain_has_div: return ('C-MODRANGE', 'BPF_MOD/BPF_DIV result range not tracked (x / 200 then clamp)')
        if base in ('libbpf_bootstrap', 'bootstrap'): return ('C-NULLREG', 'null check written as `if rA == rB` with rB a known-zero register (gcc)')
        if base == 'fsdist' and r['ver'] == '6.12': return ('C-FSDIST', 'u32 fill from a partly STACK_ZERO slot (clang -O0)')
        if r['ver'] == '6.6' and r['cfg'] == 'c21-O0': return ('C-SPILLFILL', 'narrow fill / spill of scalars at -O0 (6.6 only)')
        if r['ver'] == '6.6' and base in ('tcptop',): return ('C-SPILLFILL', 'fill of a spilled constant (gcc) (6.6 only)')
        return ('C-OTHER-REAL', 'real program, mechanism not identified')
    t = {'verifier_div_mod_bounds': ('C-MODRANGE', 'BPF_MOD/BPF_DIV range tracking'), 'verifier_bswap': ('C-BSWAP', 'BPF_END bitwise tracking'),
         'verifier_linked_scalars': ('C-LINKED', 'linked-register (id + delta) tracking'), 'verifier_subreg': ('C-SUBREG', 'alu32/arsh shift value tracking'),
         'verifier_bounds': ('C-BOUNDS', 'tnum/bounds refinement'), 'verifier_array_access': ('C-ARRAYNULL', 'nullness elided for constant-key array lookups'),
         'verifier_mul': ('C-MUL', 'BPF_MUL precision'), 'verifier_spill_fill': ('C-SPILLFILL', 'spill/fill tracking (6.6 only)'),
         'verifier_global_ptr_args': ('C-GLOBALARGS', 'global subprog pointer args'), 'verifier_global_subprogs': ('C-GLOBALARGS', 'global subprog pointer args'),
         'verifier_loops1': ('C-OTHER', 'infinite-loop detection'), 'test_global_func_deep_stack': ('C-FRAMES', 'call-frame limit counts only static-call frames (global subprograms reset it); old limit 8'),
         'test_global_func7': ('C-VOIDGLOBAL', 'void global function'), 'exceptions': ('C-VOIDGLOBAL', 'void global function'),
         'timer_start_deadlock': ('C-TIMER', 'map value nullness (constant-key lookup elision)'), 'timer_start_delete_race': ('C-TIMER', 'map value nullness (constant-key lookup elision)'),
         'test_task_local_data': ('C-TASKDATA', 'task local data'), 'iters': ('C-OTHER', 'iterator test')}
    k = o.replace('st__', '')
    return t.get(k, ('C-OTHER', 'selftest, mechanism not identified'))

CM = {'C-MODRANGE': '44fdd581d273 bpf: Add range tracking for BPF_DIV and BPF_MOD (v7.0)',
      'C-NULLREG': '2f4cb53eed44 bpf: detect non null pointer with register operand in JEQ/JNE. (v7.1)',
      'C-BSWAP': '9d2119984224 bpf: Add bitwise tracking for BPF_END (v7.0)',
      'C-LINKED': '7a433e519364 bpf: Support negative offsets, BPF_SUB, and alu32 for linked register tracking (v7.0)',
      'C-ARRAYNULL': 'd2102f2f5d75 bpf: verifier: Support eliding map lookup nullness (v6.14)',
      'C-MUL': '1df7dad4d5c4 bpf: Improve the general precision of tnum_mul (v6.18)',
      'C-FRAMES': 'ad95d3c758d8 bpf: Only enforce 8 frame call stack limit for all-static stacks (v7.1)',
      'C-VOIDGLOBAL': '8446ded1e1a0 bpf: Allow void global functions in the verifier (v7.1)',
      'C-TIMER': 'd2102f2f5d75 bpf: verifier: Support eliding map lookup nullness (v6.14)',
      'C-FSDIST': '37cce22dbd51 bpf: verifier: Refactor helper access type tracking (v6.14) [medium-high, inferred]',
      'C-SUBREG': 'bffacdb80b93 bpf: Recognize special arithmetic shift in the verifier (v7.0; backported into 6.12.120)'}
BOUNDS = [(r'bounds_refinement_tnum', 'efc11a667878 bpf: Improve bounds when tnum has a single possible value (v7.0)'),
          (r'deduce64_from_32', 'bbc631085503 bpf: replace min/max fields with struct cnum{32,64} (v7.2) [medium-high]'),
          (r'refinement_32bounds_not_overwriting', '9e5fcb003aec bpf: Avoid one round of bounds deduction (v7.1) [medium-high]'),
          (r'tnums_equal_impossible', 'b254c6d816e5 bpf: Simulate branches to prune based on range violations (v7.1)'),
          (r'bounds_deduct_positive_overlap', '00bf8d0c6c9b bpf: Improve bounds when s64 crosses sign boundary (v6.17; stable backport in 6.12.120)'),
          (r'(jeq|jne)_disagreeing_tnums', 'f41345f47fb2 bpf: Use tnums for JEQ/JNE is_branch_taken logic (v6.18; stable backport in 6.12.120)'),
          (r'signed_unsigned_intersection32', 'fbc7aef517d8 bpf: Fix u32/s32 bounds when ranges cross min/max boundary (v7.0; stable backport in 6.12.120)'),
          (r'reg_(not_)?equal_const', 'd028f87517d6 bpf: make the verifier tracks the "not equal" for regs (v6.8)'),
          (r'or_scalar_fork_allows_inbounds', 'bffacdb80b93 bpf: Recognize special arithmetic shift in the verifier (v7.0; stable backport in 6.12.120)')]
SPILL = [(r'spill_(8|16|32|64)bit_of', '8ecfc371d829 bpf: Assign ID to scalars on spill (v6.9)'),
         (r'fill_32bit_after_spill_64bit|u16_offset_to_skb_data', 'c1e6148cb4f8 bpf: Preserve boundaries and track scalars on narrowing fill (v6.9)'),
         (r'spill_unbounded', 'e67ddd9b1cff bpf: Track spilled unbounded scalars (v6.9)'),
         (r'var_off_write_over_scalar_spill', '4639eb9e30ab bpf: Fix variable length stack write over spilled pointers (v7.1; stable backport in 6.12.120)')]
def commit_for(r):
    c = r['cluster_id']
    if not c: return ''
    if c == 'C-LINKED': return '98d7ca374ba4 bpf: Track delta between "linked" registers. (v6.11)' if r['prog'] == 'scalars_pos' else CM[c]
    if c == 'C-BOUNDS':
        for rx, v in BOUNDS:
            if re.search(rx, r['prog']): return v
        return ''
    if c == 'C-SPILLFILL':
        if r['kind'] == 'synthetic':
            for rx, v in SPILL:
                if re.search(rx, r['prog']): return v
            return ''
        return 'c1e6148cb4f8 bpf: Preserve boundaries and track scalars on narrowing fill (v6.9) [tcptop]' if 'tcptop' in r['obj'] else '8ecfc371d829 bpf: Assign ID to scalars on spill (v6.9) [medium, inferred]'
    if c == 'C-OTHER':
        if 'verifier_loops1' in r['obj']: return 'd5b892fd607a bpf: make infinite loop detection in is_state_visited() exact (v6.9)'
        if 'iters' in r['obj']: return '67420501e868 bpf: generalize reg_set_min_max() to handle non-const register comparisons (v6.8) [medium]'
        return ''
    if c == 'C-OTHER-REAL':
        if 'simple_product' in r['obj'] and r['cfg'] == 'gcc-O2': return 'c1e6148cb4f8 bpf: Preserve boundaries and track scalars on narrowing fill (v6.9) [medium-low, inferred]'
        return 'not identified'
    return CM.get(c, '')

def kind(r):
    if r['origin'] == 'real': return 'real'
    return 'synthetic' if r['obj'].startswith('st__verifier_') else 'selftest-C'

def liftable(r):
    if r['cls'] != 'F': return ''
    m = r['old_msg']
    mm = re.search(r"kfunc '(\w+)'", m)
    if mm and mm.group(1) in LIFT_KFUNC: return 'kfunc renamed to _impl in this kernel'
    if re.search(r'unknown opcode e5', m): return 'may_goto (6.6)'
    if re.search(r'unknown opcode (d3|cb)|BPF_ATOMIC uses invalid atomic opcode', m): return 'load-acquire/store-release'
    return ''

def chain_has_div(ver, path, prog, cache={}):
    if ver not in cache:
        d = {}
        for l in open(f'{RAW}/old/old_{ver}.jsonl'):
            r = json.loads(l); d[(r['path'].replace('stage_c/', ''), r['prog'])] = r
        cache[ver] = d
    r = cache[ver].get((path, prog))
    if not r: return False
    return any(re.search(r'before \d+: \(\w\w\) .* s?(%=|/=) ', ln) for ln in r['log'])


def build(ver):
    rows = list(csv.DictReader(open(f'{HERE}/results/classified_{ver}.csv')))
    out = []
    for r in rows:
        r['ver'] = ver
        cid, clabel = cluster_of(r, chain_has_div(ver, f"{r['cfg']}/{r['obj']}", r['prog'])) if r['cls'] == 'V' else ('', '')
        row = dict(ver=ver, cfg=r['cfg'], obj=r['obj'], prog=r['prog'], sha256=r['sha256'], kind=kind(r) if r['cls'] == 'V' else ('real' if r['origin'] == 'real' else 'selftest'),
                   cls=r['cls'], reason=r['reason'] if r['cls'] == 'F' else '', cluster_id=cid, cluster=clabel, old_message=r['old_msg'][:200], liftable=liftable(r),
                   oracle_vload=r['oracle_vload'], upstream_commit='')
        row['upstream_commit'] = commit_for(row)
        out.append(row)
    return out

if __name__ == '__main__':
    for ver in ('6.12', '6.6'):
        rows = build(ver)
        with open(f'{HERE}/results/version_induced_{ver}.csv', 'w', newline='') as f:
            w = csv.DictWriter(f, fieldnames=FIELDS); w.writeheader(); w.writerows(rows)
        print(ver, len(rows), 'rows')
