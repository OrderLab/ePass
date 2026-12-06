import json, os, re, collections, sys
def fail_msg(d):
    """(kind, message) from a vload jsonl record"""
    log=[l for l in d['log'] if l.strip()]
    warn=[w for w in d['warn'] if 'libbpf:' in w]
    res=d['result'].split()
    st=res[3] if len(res)>3 else 'NONE'
    if st=='OK': return ('OK','')
    skip=re.compile(r'^(processed |verification time|stack depth|max_states|mark_precise:|\d+: \(|\d+: R\d|from \d+ to|; |frame\d+: |R\d+_?w?=|caller:|callee:|\d+: safe|propagating|parent |last_idx|regs=)')
    i=len(log)-1
    while i>=0 and re.match(r'^(processed |verification time|stack depth|max_states)',log[i]): i-=1
    blk=[]
    while i>=0 and not skip.match(log[i]) and len(blk)<4:
        blk.append(log[i]); i-=1
    blk.reverse()
    if blk: return ('VERIFIER',' | '.join(blk))
    if log and not warn: return ('VERIFIER','?'+log[-1][:120])
    return ('LIBBPF', ' | '.join(w.replace('libbpf: ','') for w in warn[:2]))
if __name__=='__main__':
    ver=sys.argv[1]
    c=collections.Counter(); ex={}
    for l in open(os.path.join(os.environ['EVAL_RAW'], 'version-induced', 'old', f'old_{ver}.jsonl')):
        d=json.loads(l); k,m=fail_msg(d)
        n=re.sub(r"'[^']*'","'X'",m); n=re.sub(r'0x[0-9a-f]+','H',n); n=re.sub(r'\b\d+\b','N',n); n=re.sub(r'R\d','Rn',n)
        c[(k,n[:140])]+=1; ex.setdefault((k,n[:140]),(d['path'],d['prog'],m[:200]))
    for (k,n),v in c.most_common(): print(v,k,n,'   e.g.',ex[(k,n)][0].split('/')[-1],ex[(k,n)][1])
