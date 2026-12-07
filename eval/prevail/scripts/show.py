#!/usr/bin/env python3
"""show.py <objdir> <jsonl> <obj-substring> <prog>: print pvcheck result details for one program."""
import sys, json
objdir, jl, osub, prog = sys.argv[1:5]
for l in open(jl):
    d = json.loads(l)
    if osub in d['obj'] and d['prog'] == prog:
        print(d['obj'], d['prog'], d['section'], d['type'], d['status'], 'ninsn', d['ninsn'])
        for e in d['errors'][:3]:
            print('  ERR at', e['at'], e['msg']); print('  INS', e['ins']); print('  SRC', e['src'].strip().replace('\n', '\n      '))
            print('  PRE', e['pre'][:1500].replace('\n', '\n      '))
        p = d.get('probe')
        if p: print('  PROBE', json.dumps(p)[:1500])
