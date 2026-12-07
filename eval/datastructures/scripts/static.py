#!/usr/bin/env python3
"""Static per-program table: bytecode insns (.o), xlated insns, JITed bytes, verifier insns, load ms."""
import json, os, subprocess, re, sys, collections
def env(name):
    v = os.environ.get(name)
    if not v: sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
OBJDUMP = env('EVAL_LLVM_BIN') + '/llvm-objdump'
BUILD = os.environ.get('DS_BUILD') or env('EVAL_OBJS') + '/datastructures/build'   # objects made by `make`
order = sys.argv[2].split(',') if len(sys.argv) > 2 else ['A','Ap','B','Bn','C','Cc','D','De','N']
progs = ['p_alloc','p_list_ins','p_list_find','p_list_del','p_bst_ins','p_bst_find','p_bst_del','p_bst_first','p_bst_delmin','p_ht_ins','p_ht_find','p_ht_del']
def objcount(v):
    out = subprocess.run([OBJDUMP,'-d','--no-show-raw-insn',f'{BUILD}/bench_{v}.bpf.o'],capture_output=True,text=True).stdout
    # ld_imm64 occupies two slots; the disassembler prints one line with 'll' -> count slots
    cnt2=collections.Counter(); cur=None
    for l in out.splitlines():
        m=re.match(r'^[0-9a-f]+ <(\w+)>:',l)
        if m:
            if not m.group(1).startswith('LBB'): cur=m.group(1)
            continue
        m=re.match(r'^\s+(\d+):\s(.*)',l)
        if m and cur:
            cnt2[cur]+= 2 if m.group(2).rstrip().endswith(' ll') else 1
    return cnt2
stat = collections.defaultdict(dict); objl = {}; maps = {}
for line in open(sys.argv[1]):
    if not line.startswith('{'): continue
    r=json.loads(line)
    if r['kind']=='prog': stat[r['v']][r['prog']] = r
    elif r['kind']=='object': objl[r['v']] = r['load_ms']
    elif r['kind']=='maps_only': maps[r['v']] = r['load_ms']
print('bytecode instruction slots in the .o file (ld_imm64 = 2 slots)')
print('| prog | ' + ' | '.join(order) + ' |'); print('|---|' + '---|'*len(order))
cnts = {v: objcount(v) for v in order}
for p in progs: print(f'| {p} | ' + ' | '.join(str(cnts[v].get(p,'-')) for v in order) + ' |')
for key,title in (('xlated_insns','xlated insns after the verifier rewrite'),('jited_bytes','JITed x86-64 bytes'),('verified_insns','verifier insns processed')):
    print(f'\n{title}')
    print('| prog | ' + ' | '.join(order) + ' |'); print('|---|' + '---|'*len(order))
    for p in progs: print(f'| {p} | ' + ' | '.join(str(stat[v].get(p,{}).get(key,'-')) for v in order) + ' |')
print('\nload time of the whole object (ms, all programs) / maps only (ms)')
print('| | ' + ' | '.join(order) + ' |'); print('|---|' + '---|'*len(order))
print('| object | ' + ' | '.join(f"{objl.get(v,0):.1f}" for v in order) + ' |')
print('| maps only | ' + ' | '.join(f"{maps.get(v,0):.1f}" for v in order) + ' |')
