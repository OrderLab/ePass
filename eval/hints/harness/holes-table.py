#!/usr/bin/env python3
import re, os, sys
def env(name):
    v = os.environ.get(name)
    if not v: sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
HINTS_WORK = os.environ.get('HINTS_WORK') or os.path.join(env('EVAL_WORK'), 'hints')
# raw run output; to rebuild the tables from the committed data use HINTS_RESULTS=<eval>/hints/results/raw
R = (os.environ.get('HINTS_RESULTS') or os.path.join(HINTS_WORK, 'results')) + '/'
def parse(path):
    out=[]; cur=None
    for l in open(path,errors='replace'):
        l=l.rstrip('\n')
        if l.startswith('CMD '):
            cur={'cmd':l[4:],'res':None,'extra':[]}; out.append(cur)
        elif cur is not None:
            if l.startswith('RESULT'):
                cur['res']=dict(re.findall(r'(\w+)=("[^"]*"|\S+)',l))
            elif l.startswith(('TESTRUN','EXT','TCSETUP')):
                cur['extra'].append(l)
    return out
def fmt(c):
    d=c['res']
    if d is None: return 'no result'
    s=('ACCEPT' if d['verdict']=='OK' else 'REJECT')+f" (insns {d['insns']}"
    if 'applied' in d and d['applied'] != '-1': s+=f", applied {d['applied']}"
    s+=')'
    for e in c['extra']:
        m=re.search(r'retval=(\d+)',e)
        if m: s+=f", retval {m.group(1)}"
        if e.startswith('EXT'): s+=', '+e.split(' (')[0]
    if d['verdict']!='OK': s+=' "'+d.get('msg','').strip('"')[:58]+'"'
    return s
names={
 'hints/s1h-pre63.hint s1h.o s1h_loop_mg':'hole 1: PRE [0,63], callee whose insn 0 is a may_goto loop header (`s1h_loop_mg`)',
 'hints/s1h-pre63.hint s1h.o s1h_loop_nomg':'hole 1: same loop header without may_goto (`s1h_loop_nomg`)',
 'hints/s1h-exc-post.hint s1h2.o s1h_exc':'(c) POST on the exception callback (`s1h_exc`)',
 'hints/s1h-exc2-pre.hint s1h2.o s1h_exc2':'(c) PRE on the exception callback (`s1h_exc2`)',
 '--also tc_target --tcmap jmp s1h2.o s1h_tc':'(b2) no hint: tail call in a global function (`s1h_tc`)',
 '--also tc_target --tcmap jmp -H hints/s1h-tc-post.hint s1h2.o s1h_tc':'(b2) POST [0,63] on that function: tail call returns 1000 into the caller',
 '--ext s1h_ext.o:ext_g_fr:g_fr s1h2.o s1h_frep':'(d) no hint, freplace extension returning 1000 (`s1h_frep`)',
 '--ext s1h_ext.o:ext_g_fr:g_fr -H hints/s1h-frep-post.hint s1h2.o s1h_frep':'(d) POST [0,63] on the replaced function',
 'hints/s1h-gen-first-loop.hint s1h.o s1h_loop_mg':'(a) GENERALIZE [0,63] at the callee entry / loop header',
 'hints/s1h-gen-first-global.hint neg.o n_sub_global':'(a) GENERALIZE [0,63] at a global callee entry (`n_sub_global`)',
 'hints/s1h-gen-first-global-full.hint neg.o n_sub_global':'(a) GENERALIZE full range at a global callee entry',
 'hints/s1h-cb-gen.hint s1h2.o s1h_cb':'(a) GENERALIZE [0,63] at a `bpf_loop` callback entry',
 'hints/s1h-gcb-pre.hint s1h2.o s1h_gcb':'(c) PRE on a global function used as callback (`s1h_gcb`)',
}
import sys
a=parse(R+'vm-holes-all-holes-v1.log'); b=parse(R+'vm-holes-all-v2.log')
print('| test | earlier contract code, kernel holes-v1 (before the soundness fixes) | shipped v2 (after) |')
print('|---|---|---|')
for x,y in zip(a,b):
    key=x['cmd'].replace('-l 4 ','').replace('-t 1 ','')
    key=key.replace('-H ','')
    nm=None
    for k,v in names.items():
        if key.strip()==k.replace('-H ','').strip() or key.strip().endswith(' '+k.replace('-H ','').strip()) :
            nm=v
    if nm is None: continue
    print(f"| {nm} | {fmt(x)} | {fmt(y)} |")
