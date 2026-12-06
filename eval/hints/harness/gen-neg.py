#!/usr/bin/env python3
"""Hint files and command list for the negative tests (progs/neg.bpf.c)."""
import os, sys, subprocess
def env(name):
    v = os.environ.get(name)
    if not v: sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
HINTS_WORK = os.environ.get('HINTS_WORK') or os.path.join(env('EVAL_WORK'), 'hints')
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
H = HINTS_WORK + '/gen/hints'
os.makedirs(H, exist_ok=True)
os.makedirs(HINTS_WORK + '/gen/cmds', exist_ok=True)
out = []

def sym(name):
    t = subprocess.check_output([env('EVAL_LLVM_BIN') + '/llvm-readelf', '-s', f'{HINTS_WORK}/progs/out/neg.o'], text=True)
    for l in t.splitlines():
        f = l.split()
        if len(f) >= 8 and f[7] == name:
            return int(f[1], 16)
TAB64 = sym('tab64')
U64 = 18446744073709551615

def hint(name, *lines):
    open(f'{H}/neg-{name}.hint', 'w').write('\n'.join(lines) + '\n')

def case(prog, expect, hname=None, flags='', extra='', obj='neg.o'):
    h = f' -H hints/neg-{hname}.hint' if hname else ''
    out.append(f'# EXPECT {prog} {hname or "nohint"}: {expect}')
    out.append(f'-l 4 {flags}{h} {extra} {obj} {prog}'.replace('  ', ' '))

# --- n_unsafe: index unbounded ---------------------------------------------
hint('unsafe-narrow', '4 r1 0 63')
hint('unsafe-equal', '4 r1 0 4294967295')
hint('unsafe-full', f'4 r1 0 {U64} -9223372036854775808 9223372036854775807')
hint('unsafe-ptr', f'4 r2 {TAB64} {TAB64 + 1000}')
case('n_unsafe', 'REJECT')
case('n_unsafe', 'REJECT, narrowing ignored (applied=0)', 'unsafe-narrow')
case('n_unsafe', 'REJECT, equal range applied (identity)', 'unsafe-equal')
case('n_unsafe', 'REJECT, full range applied', 'unsafe-full')
case('n_unsafe', 'REJECT, pointer offset widened', 'unsafe-ptr')
# --- n_mask255 / n_mask63 ---------------------------------------------------
hint('mask255-narrow', '4 r0 0 63')
hint('mask63-wide', '4 r0 0 255')
hint('mask63-equal', '4 r0 0 63')
hint('mask63-ptrwide', f'4 r1 {TAB64} {TAB64 + 1000}')
case('n_mask255', 'REJECT')
case('n_mask255', 'REJECT, narrowing ignored', 'mask255-narrow')
case('n_mask63', 'ACCEPT')
case('n_mask63', 'REJECT (hint too wide -> access check fails)', 'mask63-wide')
case('n_mask63', 'ACCEPT (hint equals verifier range)', 'mask63-equal')
case('n_mask63', 'REJECT (pointer offset hint too wide)', 'mask63-ptrwide')
# --- pointers ---------------------------------------------------------------
hint('ptr-ctx', '2 r1 0 10')
hint('ptr-pkt', '6 r1 0 10', '6 r2 0 10', '6 r10 0 10')
hint('ptr-fp', '6 fp-8 0 10')
case('n_ptr', 'ACCEPT')
case('n_ptr', 'ACCEPT, ctx hint ignored', 'ptr-ctx')
case('n_ptr', 'ACCEPT, packet/data_end/fp hints ignored', 'ptr-pkt')
case('n_ptr', 'ACCEPT, empty stack slot hint ignored', 'ptr-fp')
# --- precision pass-through (n_prec_*) -------------------------------------
hint('prec', '6 r7 0 10')
hint('prec-const5', '6 r7 5 5')
hint('prec-stack', '6 fp-8 0 10')
hint('prec-stack-wide', '6 fp-8 0 1000')
for fl in ('', '--state-freq'):
    case('n_prec_a', 'REJECT', None, fl)
    case('n_prec_a', 'REJECT (safe path first; hint applied there; unsafe path must NOT be pruned)', 'prec', fl)
    case('n_prec_b', 'REJECT', None, fl)
    case('n_prec_b', 'REJECT (unsafe path first)', 'prec', fl)
    case('n_prec_a', 'REJECT (hint [5,5] only fits the safe path)', 'prec-const5', fl)
    case('n_prec_ok', 'ACCEPT', None, fl)
    case('n_prec_ok', 'ACCEPT (hint applies to both paths)', 'prec', fl)
    case('n_prec_ok', 'ACCEPT (hint [5,5] fits one path only)', 'prec-const5', fl)
    case('n_prec_stack', 'REJECT', None, fl)
    case('n_prec_stack', 'REJECT (stack slot hint)', 'prec-stack', fl)
    case('n_spill_ok', 'ACCEPT', None, fl)
    case('n_spill_ok', 'ACCEPT (stack slot hint applied)', 'prec-stack', fl)
    case('n_spill_ok', 'ACCEPT, hint too wide for the later access? [0,1000] must REJECT', 'prec-stack-wide', fl)
# --- loops with wrong ranges ------------------------------------------------
hint('loop-narrow', '1 r1 0 999')
hint('loop-exact2000', '1 r1 0 1999')
hint('loop-true3M', '1 r1 0 2999999')
case('n_loop_2000', 'ACCEPT', obj='neg2.o')
case('n_loop_2000', 'ACCEPT but slow: hint [0,999] fits only the first 1000 iterations', 'loop-narrow', obj='neg2.o')
case('n_loop_2000', 'ACCEPT, O(1): exact range', 'loop-exact2000', obj='neg2.o')
case('n_loop_3000000', 'REJECT (unsafe: arr is 1 MiB)', obj='neg2.o')
case('n_loop_3000000', 'REJECT, narrow hint', 'loop-narrow', obj='neg2.o')
case('n_loop_3000000', 'REJECT, true range hint (access check fails)', 'loop-true3M', obj='neg2.o')
# --- subprograms (frames) ---------------------------------------------------
hint('sub-static-ok', '8 r1 0 63')
hint('sub-static-wide', '8 r1 0 255')
case('n_sub_static_ok', 'ACCEPT')
case('n_sub_static_ok', 'ACCEPT, hint inside static callee (frame 1)', 'sub-static-ok')
case('n_sub_static_ok', 'REJECT, too-wide hint inside callee', 'sub-static-wide')
case('n_sub_static_bad', 'REJECT')
case('n_sub_static_bad', 'REJECT, narrowing hint inside callee ignored', 'sub-static-ok')
hint('sub-global', '8 r1 0 63')
case('n_sub_global', 'REJECT (global callee verified with unknown arg)')
case('n_sub_global', 'REJECT: GENERALIZE cannot narrow the argument (needs CONTRACT)', 'sub-global')
# --- malformed records ------------------------------------------------------
raw = [
 ('kind0', 'raw 4 0 0 1 0 63 0 63'), ('kind9', 'raw 4 9 0 1 0 63 0 63'),
 ('lockind7', 'raw 4 1 7 1 0 63 0 63'), ('reg12', 'raw 4 1 0 12 0 63 0 63'),
 ('regm1', 'raw 4 1 0 65535 0 63 0 63'),
 ('stack-4', 'raw 4 1 1 65532 0 63 0 63'), ('stack-520', 'raw 4 1 1 65016 0 63 0 63'),
 ('stack+8', 'raw 4 1 1 8 0 63 0 63'), ('stack0', 'raw 4 1 1 0 0 63 0 63'),
 ('umin-gt-umax', 'raw 4 1 0 1 100 50 100 50'), ('smin-gt-smax', 'raw 4 1 0 1 0 63 50 20'),
 ('insn-beyond', 'raw 99999 1 0 1 0 63 0 63'), ('insn-ldimm64-2nd', 'raw 3 1 0 1 0 63 0 63'),
 ('kind-contract-pre', 'raw 4 2 0 1 0 63 0 63'),
]
for n, l in raw:
    hint('garbage-' + n, l)
    case('n_mask63', 'load fails (-EINVAL) or hint ignored; never accepted-with-effect', 'garbage-' + n)
hint('one', '4 r0 0 63')
for fl in ('--rec-size 8', '--rec-size 42', '--rec-size 44', '--rec-size 48', '--rec-size 300',
           '--cnt 0', '--cnt 100000', '--cnt 3', '--bad-ptr'):
    case('n_mask63', f'malformed attr: {fl}', 'one', '', fl)
# --- privilege ----------------------------------------------------------------
case('n_unpriv', 'unprivileged, no hints: ACCEPT', None, '--drop-priv')
case('n_unpriv', 'unprivileged WITH hints: EPERM', 'one', '--drop-priv')
open(HINTS_WORK + '/gen/cmds/cmds-neg.txt', 'w').write('\n'.join(out) + '\n')
print(len(out), 'lines; TAB64 offset', TAB64)
