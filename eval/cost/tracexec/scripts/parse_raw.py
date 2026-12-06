#!/usr/bin/env python3
"""parse ytload output files into a list of dict rows: guest, loader, obj, prog, rc, processed, ..."""
import re, sys, glob, json
RX = re.compile(r'(\w+)=("([^"]*)"|\S+)')
def parse(path):
    rows = []
    cur = None
    for line in open(path, errors='replace'):
        line = line.rstrip('\n')
        if line.startswith('### OBJ'):
            m = re.match(r'### OBJ (\S+) guest=(\S+) loader=(\S+)', line)
            cur = dict(obj=m.group(1), guest=m.group(2), loader=m.group(3))
        elif line.startswith('RESULT') and cur:
            d = dict(cur)
            for k, v, q in RX.findall(line[7:]):
                d[k] = q if v.startswith('"') else v
            for k in ('rc','processed','max_states_per_insn','total_states','peak_states','mark_read','usec','wall_ms','insns'):
                if k in d:
                    try: d[k] = int(d[k])
                    except: pass
            rows.append(d)
    return rows
if __name__ == '__main__':
    out = []
    for p in sys.argv[1:]: out += parse(p)
    json.dump(out, sys.stdout)
