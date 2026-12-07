#!/usr/bin/env python3
"""Classify the verdicts of the per-program loader (gload) into the failure classes used by the tables.

Usage: python3 -I classify.py <results-dir> [kernel-name ...]     (default: every <results-dir>/<name>/raw/out present)
Reads    <results-dir>/<name>/raw/out/*.csv (+ raw/out/logs/<tag>/*.log), made by run-kernel.sh
Writes   <results-dir>/<name>/matrix.csv      one row per (tag, obj, prog) with class and sub-class
Classes: ok; i = not a verifier issue (missing kfunc/helper/attach target/program type...); ii = instruction-set feature the kernel
lacks; iii = loops; iv = complexity; v = precision/bounds; vi = stack; vii = other (global-subprogram argument checks, JIT...).
"""
import csv, collections, glob, os, re, statistics, sys

if len(sys.argv) < 2:
    sys.exit('usage: python3 -I classify.py <results-dir> [kernel-name ...]')
R = sys.argv[1]
KERNELS = [  # name, label, kernel ISA level (highest -mcpu the kernel's verifier knows); vanilla guest names (g66) are accepted too
    ('u2004', 'Ubuntu 20.04', 'v3'), ('d11', 'Debian 11', 'v3'), ('u2204', 'Ubuntu 22.04', 'v3'),
    ('d12', 'Debian 12', 'v3'), ('u2404', 'Ubuntu 24.04', 'v4'), ('d13', 'Debian 13', 'v4'),
    ('g66', 'vanilla 6.6.163', 'v4'),
]
V4_FEATS = ('ldsx', 'movsx', 'sdiv', 'bswap', 'gotol')

# ------------------------------------------------------------------ classification
def feats(s):
    d = {}
    for tok in s.split():
        k, _, v = tok.partition('=')
        d[k] = int(v) if v.isdigit() else 1
    return d

ISA_PAT = re.compile(r'uses reserved fields|unknown opcode|unrecognized bpf_ld_imm64|invalid BPF_|unsupported insn|BPF_(?:CALL|ALU|ALU64|JMP|JMP32|LD|LDX|ST|STX|MOV|END|ATOMIC|CMPXCHG).*(?:not supported|unknown|invalid)|unknown insn')
LOOP_PAT = re.compile(r'back-edge|infinite loop|loop is not bounded|loop detected|too many iterations')
CPLX_PAT = re.compile(r'too complex|too large|Processed \d+ insn|complexity|BPF_COMPLEXITY_LIMIT|insn count limit')
STACK_PAT = re.compile(r'invalid indirect read from stack|invalid read from stack|stack depth|combined stack size|invalid stack|uninit|invalid indirect access to stack|variable stack access|variable-offset|stack off|stack size|Invalid stack|invalid size of register spill|misaligned stack')
PREC_PAT = re.compile(r'min value is negative|unbounded|outside of the allowed memory range|outside of the array range|invalid access to map value|invalid access to packet|math between|pointer arithmetic|invalid mem access \'(?:inv|scalar)|min value is outside|max value is outside|value is outside|off is outside|invalid access to memory|!read_ok|bounds|variable (?:ctx|map|packet)|out of bounds|invalid bpf_context access')

def classify(r, sf):
    """returns (class, sub). r: csv row dict; sf: static feature dict for (obj, prog)."""
    st = r['stage']
    e = r['errline']
    if st == 'ok':
        return 'ok', ''
    fo = feats(r['feat_orig'])
    if st == 'open':
        return 'i', 'open'
    if st == 'prepare':
        if 'failed to create' in e and 'map ' in e:
            m = re.search(r"map '([^']*)'", e)
            return 'i', 'map-create'
        if 'failed to initialize slot' in e:
            return 'i', 'prog-array-init'
        if 'extern (func ksym)' in e or 'extern (var ksym)' in e or 'ksym' in e:
            return 'i', 'kfunc-missing'
        if 'struct_ops' in e or 'struct ops' in e:
            return 'i', 'struct_ops'
        if 'CO-RE' in e or 'relocat' in e:
            return 'i', 'core-reloc'
        if 'BTF type ID' in e or 'ESRCH' in e:
            return 'i', 'attach-target-missing'
        if 'BTF' in e:
            return 'i', 'btf'
        return 'i', 'prepare-other'
    # stage == load
    proc = int(r['processed']) if r['processed'].lstrip('-').isdigit() else -1
    miss = set(r['missing_helpers'].split())
    m = re.search(r'invalid func \S*#(\d+)', e)
    if m:
        n = int(m.group(1))
        if n >= 2002000000:
            return 'i', 'kfunc-missing'
        if n == 195896080:
            return 'i', 'poisoned-ref'
        return 'i', 'helper-missing'
    if 'not found in kernel' in e or 'BTF type ID' in e or 'ESRCH' in e:
        return 'i', 'attach-target-missing'
    if e.startswith('NOLOG') or proc < 0:
        if 'BTF type ID' in e:
            return 'i', 'attach-target-missing'
        return 'i', 'prog-type/attach-unsupported' if r['ptype_ok'] == '0' else 'no-verifier-log'
    if re.search(r'kernel function|kfunc|calling kernel|function calls are not allowed|bpf_(?:iter|task|cgroup|cpumask|rcu)', e):
        return 'i', 'kfunc-unsupported'
    if re.search(r'not supported for program type|can be sleepable|Sleepable programs|is not modifiable|not allowed for|only .* program', e):
        return 'i', 'feature-unsupported(progtype/sleepable/attach)'
    if re.search(r'Arg#\d+ type|arg#\d+ |Caller passes invalid args|Global function|doesn\'t match number of subprogs|func_info|global func|subprog', e):
        if fo.get('cb'):
            return 'ii', 'callback'
        return 'vii', 'global-subprog/BTF-args'
    if 'is not allowed for' in e and 'helper' in e or 'unknown func' in e or 'cannot call GPL-restricted' in e or 'helper call is not allowed' in e or 'program of this type cannot use helper' in e:
        return 'i', 'helper-not-allowed'
    if re.search(r"R\d+ type=\S+ expected=|expected=fp, pkt|map_type|invalid map_fd|cannot pass map_type|map type", e) and not PREC_PAT.search(e):
        return 'i', 'map-type/helper-arg-type'
    if ISA_PAT.search(e):
        # only list features the running kernel really lacks (kernel version thresholds)
        m = re.match(r'(\d+)\.(\d+)', r['kernel'])
        kv = (int(m.group(1)), int(m.group(2))) if m else (99, 0)
        parts = []
        if any(fo.get(k) for k in V4_FEATS) and kv < (6, 6):
            parts.append('v4-isa')
        if fo.get('may_goto') and kv < (6, 9): parts.append('may_goto')
        if fo.get('as_cast') and kv < (6, 9): parts.append('addr_space_cast')
        if fo.get('gotox') and kv < (7, 0): parts.append('gotox')
        if fo.get('atomic_fetch') and kv < (5, 12): parts.append('atomic-fetch')
        if fo.get('ldacq') and kv < (6, 15): parts.append('load-acquire/store-release')
        if fo.get('cb') and kv < (5, 13): parts.append('callback')
        return 'ii', '+'.join(parts) if parts else 'other'
    if LOOP_PAT.search(e):
        return 'iii', 'loop'
    if CPLX_PAT.search(e):
        return 'iv', 'complexity'
    if STACK_PAT.search(e):
        return 'vi', 'stack'
    if PREC_PAT.search(e):
        return 'v', 'precision/bounds'
    if r['err'] == '-524':
        return 'vii', 'post-verifier failure (ENOTSUPP: JIT)'
    return 'vii', e[:60]

def load_static():
    d = {}
    p = os.environ.get('PORT_STATIC_FEATS', '')   # optional table of static features per program (obj, prog columns)
    if p and os.path.exists(p):
        for r in csv.DictReader(open(p)):
            d[(r['obj'], r['prog'])] = r
    return d

BORING = ('processed ', 'insns processed', 'verification time', 'stack depth', 'Validating', 'func#', '-- END', 'mark_precise',
          'last_idx', 'regs=', 'parent ', 'max_states_per_insn', "arg#0 reference type('UNKNOWN ')")

def repair_errline(name, r):
    """gload's own line filter predates the 6.x/7.x log format ('insns processed N', 'stack depth 8 max 0'): re-derive the
    error line from the saved level-4 verifier log of the program."""
    if r['stage'] != 'load':
        return
    lid = r['obj'].replace('/', '.')
    path = f"{R}/{name}/raw/out/logs/{r['tag']}/{lid}__{r['prog']}.log"
    try:
        txt = open(path, errors='replace').read()
    except OSError:
        return
    if '== verifier log (level 4)' not in txt:
        return
    sec = txt.split('== verifier log (level 4)', 1)[1].split('== verifier log (level 1', 1)[0]
    best = ''
    for ln in sec.splitlines():
        t = ln.strip()
        if not t or t.startswith(BORING) or t.startswith('; '):
            continue
        best = t
    if best:
        r['errline'] = best

def read_kernel(name, sf):
    rows = []
    for f in sorted(glob.glob(f'{R}/{name}/raw/out/*.csv')):
        tag = os.path.basename(f)[:-4]
        for r in csv.DictReader(open(f)):
            r['tag'] = tag
            repair_errline(name, r)
            r['cls'], r['sub'] = classify(r, sf.get((r['obj'], r['prog'])))
            rows.append(r)
    return rows

def write_matrix(name, rows):
    out = f'{R}/{name}/matrix.csv'
    cols = ['tag', 'kernel', 'obj', 'prog', 'prog_type', 'stage', 'err', 'cls', 'sub', 'orig_insns', 'final_insns',
            'processed', 'epass', 'isa_orig', 'isa_final', 'feat_orig', 'missing_helpers', 'epass_detail', 'errline']
    with open(out, 'w', newline='') as f:
        w = csv.DictWriter(f, cols, extrasaction='ignore')
        w.writeheader()
        w.writerows(rows)



if __name__ == '__main__':
    sf = load_static()
    for k in sys.argv[2:] or [k for k, _, _ in KERNELS if os.path.isdir(f'{R}/{k}/raw/out')]:
        rows = read_kernel(k, sf)
        write_matrix(k, rows)
        print(k, len(rows), 'rows ->', f'{R}/{k}/matrix.csv')
