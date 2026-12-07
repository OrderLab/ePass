#!/usr/bin/env python3
"""parse the output of guest/load-default-pipeline.sh: per object, per program: ePass outcome (compiled N->M or fallback reason) + RESULT"""
import re, sys
RX = re.compile(r'(\w+)=("([^"]*)"|\S+)')
def parse(path):
    res = {}
    cur = None; prog = None; note = {}
    for line in open(path, errors='replace'):
        line = line.rstrip('\n')
        if line.startswith('### OBJ'):
            cur = line.split()[2]; res[cur] = {}; note = {}
        elif cur is None: continue
        elif 'Running ePass on program' in line:
            prog = re.search(r"program '([^']+)'", line).group(1); note[prog] = {'epass': 'ran'}
        elif re.search(r"prog '([^']+)': ePass (\d+) -> (\d+) instructions", line):
            m = re.search(r"prog '([^']+)': ePass (\d+) -> (\d+) instructions", line)
            note[m.group(1)] = {'epass': 'compiled', 'in': int(m.group(2)), 'out': int(m.group(3))}
        elif line.startswith('epass:') and prog:
            if 'loading the original' in line: continue
            note.setdefault(prog, {})['reason'] = line[7:]
        elif 'ePass failed' in line:
            m = re.search(r"prog '([^']+)': ePass failed \(([^)]*)\)", line)
            if m: note.setdefault(m.group(1), {})['epass'] = 'fallback'
        elif line.startswith('RESULT'):
            d = {}
            for k, v, q in RX.findall(line[7:]): d[k] = q if v.startswith('"') else v
            for k in ('rc','processed','insns'):
                if k in d: d[k] = int(d[k])
            d.update(note.get(d['prog'], {}))
            res[cur][d['prog']] = d
    return res
if __name__ == '__main__':
    import json
    json.dump(parse(sys.argv[1]), sys.stdout)
