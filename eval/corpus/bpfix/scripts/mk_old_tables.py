#!/usr/bin/env python3
"""Tables for the original evaluation programs on 6.6, 6.12 and 7.2.8: per set, per program, and the programs whose class differs
between kernels. Each program is classified ACCEPTED / FALSE-REJ (valid, rejected) / UNBOUNDED / UNSAFE (rightly rejected) /
ENV (needs a kernel option) / BUILD / LOADER from the verifier message plus the judgements in J below.

usage: python3 -I mk_old_tables.py
Inputs : $EVAL_RAW/bpfix/old/<series>/load_merged.tsv for series 6.6, 6.12, 7.2 (parse_load_output.py over the raw outputs of
         obj/ and prebuilt/ concatenated), and optionally .../enospc_recheck.txt (level-0 re-runs of loads whose 64 MB log overflowed)
         the sources are read in place from $EPASS_REPO through old-programs.tsv (the first URL of a file, if any, is its origin)
Outputs: $EVAL_ROOT/corpus/bpfix/results/old-programs/{old_summary_by_kernel.md, old_table_<k>.md, old_classes.tsv, old_compare.md}
"""
import re, collections, glob, os, sys
def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
RAW = os.path.join(env('EVAL_RAW'), 'bpfix', 'old')
HERE = os.path.join(env('EVAL_ROOT'), 'corpus/bpfix')
RES = HERE + '/results/old-programs'
os.makedirs(RES, exist_ok=True)
KERN = collections.OrderedDict([('6.6', RAW + '/6.6/load_merged.tsv'), ('6.12', RAW + '/6.12/load_merged.tsv'), ('7.2.8', RAW + '/7.2/load_merged.tsv')])
SRC = {}
for _l in list(open(HERE + '/old-programs.tsv'))[1:]:
    _s, _n, _p = _l.rstrip('\n').split('\t')
    SRC[f'{_s}__{_n}'] = os.path.join(env('EPASS_REPO'), _p)

# --- judgments. F's own (7.2.8) plus the new ones needed on 6.x (marked NEW) ---
J = {
 'bpftests__asm': ('BUILD', 'uses ePass-private heap ecall encoding (`.byte 0x85,0x62`, src/dst regs set); meaningless on a stock kernel'),
 'bpftests__complex': ('FALSE-REJ', 'same program as SO 70841631 (xdp Host: header scan); valid and bounded (<=512*6+253 iterations) but the verifier still runs out of its 1M-insn budget'),
 'custom__complex': ('FALSE-REJ', 'same as bpftests/complex (SO 70841631)'),
 'rejected__complex': ('FALSE-REJ', 'same as bpftests/complex (SO 70841631)'),
 'evaluation__counter_complex': ('FALSE-REJ', 'same as bpftests/complex (SO 70841631)'),
 'bpftests__loop1': ('UNSAFE', 'test misuses bpf_trace_printk(ctx, t): ctx as format string and a u64 as fmt_size; invalid by construction'),
 'progs__loop1': ('UNSAFE', 'same source as bpftests/loop1'),
 'bpftests__lsm': ('ENV', 'needs CONFIG_BPF_LSM (attach BTF id of the lsm hook not found, ESRCH); no verifier verdict'),
 'progs_libbpf__lsm.bpf': ('ENV', 'needs CONFIG_BPF_LSM'),
 'progs_tengjiang__access_control': ('ENV', 'needs CONFIG_BPF_LSM'),
 'bpftests__readmap': ('UNSAFE', 'missing NULL check on bpf_map_lookup_elem result; the verifier is right'),
 'bpftests__stackmem': ('UNSAFE', 'reads the stack at r10+0 (outside the frame); the verifier is right'),
 'custom__complex3': ('FALSE-REJ', 'SO 70760516. clang >= 19 emits `r3=min(r2,r1); if r2==r3 exit; if r1==r3 exit; goto self`: the self-loop is unreachable but the verifier does not relate the registers and reports an infinite loop'),
 'rejected__complex3': ('FALSE-REJ', 'same as custom/complex3 (SO 70760516)'),
 'custom__loop1': ('UNBOUNDED', 'for (i<t) with t=bpf_ktime_get_ns() (~1e18); terminates in theory, but no usable bound: verifier explores until the 1M-insn limit. Needs a runtime counter (narrowing)'),
 'custom__mem1': ('UNSAFE', 'off-by-one: `id > 10` admits id==10, arr[10] is outside the 40-byte array; the verifier is right'),
 'progs__mem1': ('UNSAFE', 'same source as custom/mem1 (arr[10] out of bounds)'),
 'custom__mem3_nop': ('UNSAFE', 'deliberately invalid (`call(arr[20])`, comment "Not Pass")'),
 'custom__memerr1': ('UNSAFE', 'program body is just `exit` with r0 never set (uninitialised return value)'),
 'rejected__rejected_uninit_var_ret': ('UNSAFE', 'returns an uninitialised variable; clang emits bare `exit`'),
 'harness__masking2_full': ('FALSE-REJ', 'SO 77762365 (reconstruction): `len&=4095; read&=4095; if (len+read<4096) probe_read(&ev->content[len], read, ..)`; the 32-bit sum guard is not relational for the verifier'),
 'harness__maskings1_full': ('FALSE-REJ', 'SO 74178703 (reconstruction): clang drops `if (offset+i >= 1024) return` as implied by `offset+size<=1024 && i<size`; the verifier needs it'),
 'harness__q_complex_pointer_chase': ('UNSAFE', 'reads ctx->data without a bounds check'),
 'harness__q_direct_kernel_mem_access': ('UNSAFE', 'writes through a constant kernel address'),
 'harness__q_nonlin_mem_access': ('UNSAFE', 'uses the packet pointer value as an array index'),
 'harness__q_out_of_bound': ('UNSAFE', 'uses ctx->data value as index (v4: bad ctx access)'),
 'harness__q_stack_read_before_write': ('UNSAFE', 'reads an uninitialised array element, returns it'),
 'progs__counter': ('UNSAFE', 'bpf_trace_printk(fmt, count): second argument is the format length, here a variable; invalid use of the helper'),
 'progs__hashmap': ('UNSAFE', 'same misuse of bpf_trace_printk (value used as fmt length)'),
 'progs__latency': ('UNSAFE', 'same misuse of bpf_trace_printk (latency used as fmt length)'),
 'progs_tengjiang__unbounded_loop': ('UNSAFE', 'for (i=0; i>=0; i++) printk: loop never terminates (source comment: "Should not pass the verifier")'),
 'tracex7.bpf': ('ENV', 'bpf_override_return needs CONFIG_BPF_KPROBE_OVERRIDE'),
 # NEW on 6.x (valid programs that 6.6 and/or 6.12 reject, accepted by 7.2.8)
 'bpftests__mask': ('FALSE-REJ', 'NEW(6.x): `t = bpf_ktime_get_ns() % 10; a[t]` on a 10-int map array; t is in [0,9] but 6.6/6.12 do not track a range for BPF_MOD by a constant'),
 'progs__mask': ('FALSE-REJ', 'NEW(6.x): same source as bpftests/mask'),
 'evaluation__masking_mask': ('FALSE-REJ', 'NEW(6.x): same source as bpftests/mask'),
 'custom__b2b': ('FALSE-REJ', 'NEW(6.x): global (non-static) functions `void __noinline call1()` : 6.6/6.12 only accept scalar-returning global functions; void return is accepted by 7.2.8'),
 'custom__test_asm': ('FALSE-REJ', 'NEW(6.x): global function `void __noinline pk(char s)` (void return), same cause as custom/b2b'),
 'rejected__map_val_rejected': ('FALSE-REJ', 'NEW(6.x): `if (value->index < sizeof(flags)) { value->flags[value->index] = c; value->index++; }` twice; the second use reloads value->index (compiler), the check applies to the first load; accepted by 7.2.8, rejected by 6.6 and 6.12 (R2 max value outside the map value)'),
 'evaluation__masking_map_val_rejected': ('FALSE-REJ', 'NEW(6.x): same source as rejected/map_val_rejected'),
 'rejected__map_val_accepted': ('FALSE-REJ', 'NEW(6.6): the human-fixed version: `int index = value->index; if (index < 100) {flags[index]=c; index++;} if (index < 100) {flags[index]=c;..}`; clang turns the second guard into `if w1 == 99 skip`, 6.6 does not trim the bound on the != branch (R2 max 100), 6.12 does'),
 'evaluation__masking_map_val_accepted': ('FALSE-REJ', 'NEW(6.6): same source as rejected/map_val_accepted'),
}
for k in ['speed_20','speed_30','speed_50','speed_70','speed_100','speed_120']:
    J['evaluation_speed__'+k] = ('UNSAFE', 'compile-speed benchmark, not meant to load: `bpf_trace_printk(fmt, i)` with i starting at 0 (zero-sized read)')
CLASSES = ['ACCEPTED','FALSE-REJ','UNBOUNDED','UNSAFE','ENV','BUILD','LOADER']

def load(path):
    d = collections.OrderedDict()
    for l in open(path):
        r = (l.rstrip('\n').split('\t') + [''] * 9)[:9]
        m = re.match(r'(.+)\.(v3|v4)\.o$', r[0])
        key = (m.group(1) if m else r[0][:-2], r[1]); cpu = m.group(2) if m else 'v3'
        d.setdefault(key, {})[cpu] = dict(ver=r[2], errno=r[3], insns=r[4], vt=r[5], proc=r[6], err=r[7], lib=r[8])
    return d

# ENOSPC overrides: level-1 loads whose 64 MB log buffer overflowed (errno 28) were re-run at level 0 (raw/enospc_recheck_<guest>.txt)
def enospc_overrides(guest):
    ov = {}
    p = f'{RAW}/{guest}/enospc_recheck.txt'
    if not os.path.exists(p): return ov
    for l in open(p):
        m = re.match(r'RESULT (\S+?)(?:\.o)? (\S+) (OK|FAIL) errno=(\d+)', l)
        if m: ov[(os.path.basename(m.group(1)), m.group(2))] = (m.group(3), m.group(4))
    return ov
OV = {'6.12': enospc_overrides('6.12'), '6.6': enospc_overrides('6.6')}

def origin(setfile):
    p = SRC.get(setfile)
    if not p or not os.path.exists(p): return ''
    t = open(p, errors='replace').read(1500)
    m = re.search(r'https?://[^\s\)\*]+', t)
    return m.group(0) if m else ''

data = {k: load(p) for k, p in KERN.items()}
for k in ('6.12', '6.6'):
    for (o, prog), v in data[k].items():
        for cpu, r in v.items():
            if r['ver'] == 'FAIL' and r['errno'] == '28':
                ov = OV[k].get((f'{o}.{cpu}', prog)) or OV[k].get((f'{o}.{cpu}.o', prog))
                if ov:
                    r['ver'] = ov[0]; r['errno'] = ov[1]; r['err'] = ''; r['note'] = 'level-1 ENOSPC (log overflow) re-run at level 0'
keys = list(data['7.2.8'].keys())

def classify(k, key):
    v = data[k][key]
    o = key[0]
    base = o.split('__', 1)[1] if '__' in o else o
    if all(x['ver'] == 'OK' for x in v.values()): return 'ACCEPTED', ''
    j = J.get(o) or J.get(base)
    if j: return j
    return 'LOADER', 'not a verifier verdict (old object needs a program type / legacy map definitions modern libbpf rejects)'

rows = []   # (set, objkey, prog, {kernel: (cls, note)})
for key in keys:
    o, prog = key
    if o.startswith('bpftrace__'): continue
    sset = o.split('__', 1)[0] if '__' in o else 'prebuilt'
    rows.append((sset, o, prog, {k: classify(k, key) for k in KERN}))

def summarize(k):
    c = collections.Counter()
    for sset, o, prog, cl in rows: c[(sset, cl[k][0])] += 1
    return c
sums = {k: summarize(k) for k in KERN}
sets = sorted(set(s for s, _, _, _ in rows))
with open(f'{RES}/old_summary_by_kernel.md', 'w') as fh:
    fh.write('| set | n | ' + ' | '.join(f'{k}: acc / false-rej / unbounded / rightly-rej / env / other' for k in KERN) + ' |\n|---|---|' + '---|' * len(KERN) + '\n')
    tot = {k: collections.Counter() for k in KERN}
    for s in sets + ['ALL']:
        cells = []
        n = 0
        for k in KERN:
            if s == 'ALL': c = tot[k]
            else:
                c = collections.Counter({cl: sums[k][(s, cl)] for cl in CLASSES}); tot[k].update(c)
            n = sum(c.values())
            cells.append(f"{c['ACCEPTED']} / {c['FALSE-REJ']} / {c['UNBOUNDED']} / {c['UNSAFE']} / {c['ENV']} / {c['BUILD']+c['LOADER']}")
        fh.write(f'| {s if s != "ALL" else "**ALL**"} | {n} | ' + ' | '.join(cells) + ' |\n')
print(open(f'{RES}/old_summary_by_kernel.md').read())

# per-kernel full tables (non-accepted programs)
for k in KERN:
    with open(f'{RES}/old_table_{k}.md', 'w') as fh:
        fh.write(f'Kernel {k}. v3/v4 = verdict of the clang-21 `-mcpu=v3` / `-mcpu=v4` build (errno).\n\n| set | program (obj::func) | origin | v3 | v4 | insns | verifier error | judgment | note |\n|---|---|---|---|---|---|---|---|---|\n')
        for sset, o, prog, cl in rows:
            if cl[k][0] == 'ACCEPTED': continue
            v = data[k][(o, prog)]
            f = lambda c: (v[c]['ver'] + (' ' + v[c]['errno'] if v[c]['ver'] != 'OK' else '')) if c in v else '-'
            e = ''
            for c in ('v3', 'v4'):
                if c in v and v[c]['ver'] != 'OK':
                    e = v[c]['err'] or v[c]['lib']; break
            if len(e) > 110: e = e[:107] + '...'
            r0 = v.get('v3', v.get('v4'))
            nm = o.split('__', 1)[-1] + ('::' + prog if prog != 'prog' else '')
            fh.write('| ' + ' | '.join(x.replace('|', '\\|') for x in (sset, nm, origin(o), f('v3'), f('v4'), r0['insns'], e, cl[k][0], cl[k][1])) + ' |\n')

# classes per program, all kernels, TSV (the input for the later stages)
with open(f'{RES}/old_classes.tsv', 'w') as fh:
    fh.write('set\tobj\tprog\t' + '\t'.join(f'class_{k}' for k in KERN) + '\n')
    for sset, o, prog, cl in rows:
        fh.write(f'{sset}\t{o}\t{prog}\t' + '\t'.join(cl[k][0] for k in KERN) + '\n')

# comparison: programs whose class differs between kernels
with open(f'{RES}/old_compare.md', 'w') as fh:
    fh.write('| set | program | 6.6 | 6.12 | 7.2.8 | error 6.6 | error 6.12 |\n|---|---|---|---|---|---|---|\n')
    for sset, o, prog, cl in rows:
        if len(set(cl[k][0] for k in KERN)) > 1:
            def er(k):
                v = data[k][(o, prog)]
                for c in ('v3', 'v4'):
                    if c in v and v[c]['ver'] != 'OK': return (v[c]['err'] or v[c]['lib'])[:90]
                return ''
            fh.write(f"| {sset} | {o.split('__',1)[-1]}::{prog} | {cl['6.6'][0]} | {cl['6.12'][0]} | {cl['7.2.8'][0]} | {er('6.6')} | {er('6.12')} |\n")
print(open(f'{RES}/old_compare.md').read())
