#!/usr/bin/env python3
import re, sys
exp = None
for l in open(sys.argv[1]).read().splitlines():
    if l.startswith('# EXPECT'):
        exp = l[9:]
    elif l.startswith('RESULT'):
        d = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', l))
        print(f"{exp[:100]:100s} | {d['verdict']:4s} err={d['err']:>3s} insns={d['insns']:>6s} h/app/ign={d.get('hints','-')}/{d.get('applied','-')}/{d.get('ignored','-')} {d.get('msg','')[:60]}")
