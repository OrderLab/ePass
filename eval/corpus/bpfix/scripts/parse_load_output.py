#!/usr/bin/env python3
"""python3 -I parse_load_output.py RAW.txt > OUT.tsv : parse a raw load output (guest/load-old.sh) -> TSV (obj, prog, verdict, errno, insns, vtime_us, processed, error, libbpf)"""
import sys, re
rows=[]; cur=None; log=[]; inlog=False; lib=[]; hdr=None
for line in open(sys.argv[1], errors='replace'):
    line=line.rstrip('\n')
    if line.startswith('##### '):
        hdr=line[6:]; lib=[]; continue
    if line.startswith('libbpf:'): lib.append(line[8:]); continue
    if line.startswith('RESULT '):
        cur=line.split(); continue
    if line=='BEGIN LOG': inlog=True; log=[]; continue
    if line=='END LOG':
        inlog=False
        d=dict(kv.split('=',1) for kv in cur[4:] if '=' in kv) if cur and len(cur)>4 else {}
        verdict=cur[3] if cur and len(cur)>3 else '?'
        cand=[l for l in log if l and not re.match(r'^(verification time|stack depth|insns processed|processed \d+ insns|\d+: \(|\d+: R\d|from \d+ to \d+|;|propagating|safe$|last_idx|regs=|parent didn|BEGIN|END|cur state|old state)', l)]
        err=cand[-1] if cand else ''
        # fallback: 'BPF program is too large' sits above nothing
        rows.append((cur[1].split('/')[-1], cur[2], verdict, d.get('errno',''), d.get('insns',''), d.get('vtime_us',''), d.get('processed',''), err, ' | '.join(l for l in lib if 'failed to load object' not in l and 'BPF program load failed' not in l and 'failed to load:' not in l)))
        continue
    if inlog: log.append(line)
    elif line.startswith('RESULT'): pass
# also RESULT lines without logs (OPENFAIL etc.) are handled above only with log; capture separately
for r in rows: print('\t'.join(r))
