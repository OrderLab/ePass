#!/usr/bin/env python3
"""cmp-vanilla.py OUT.md VAN.txt...: objects with the section on an unmodified kernel. Per program: the stock load
(stock libbpf, original object) against the repository's libbpf on the object with the section: verdict, processed,
xlated hash, jited size, BPF_PROG_LOAD calls, and the attributes of the last call."""
import collections, re, sys
def kv(s):
    return dict(re.findall(r'(\w+)=("[^"]*"|\S+)', s))
st, pp, msg = {}, {}, {}
for f in sys.argv[2:]:
    for line in open(f):
        w = line.rstrip('\n').split(' ', 2)
        if len(w) < 3:
            continue
        if w[0] == 'STOCK':
            st[w[1]] = kv(w[2])
        elif w[0] == 'PIPE':
            pp[w[1]] = kv(w[2])
        elif w[0] == 'PIPEV':
            msg[w[1]] = w[2]
c = collections.Counter()
bad = []
for k, s in st.items():
    p = pp.get(k, {})
    c['programs'] += 1
    hinted = p.get('hinted') == '1'
    c['with_records'] += hinted
    same = all(s.get(x) == p.get(x) for x in ('verdict', 'err', 'processed', 'xlated_hash', 'jited'))
    c['same_verdict_count_code'] += same
    c['same_attr_last_load'] += s.get('attr') == p.get('attr')
    loads = int(p.get('loads', 0))
    c['loads_%d' % loads] += 1
    c['extra_load_ok'] += (loads - int(s.get('loads', 0))) <= 1
    c['retry_message'] += 'failed' in msg.get(k, '') and 'loading again without them' in msg.get(k, '')
    if not same or loads - int(s.get('loads', 0)) > 1:
        bad.append(k)
out = ['# Objects with the section on unmodified Linux 6.12.120', '',
       '| | programs |', '|---|---|']
for k in ('programs', 'with_records', 'same_verdict_count_code', 'same_attr_last_load', 'extra_load_ok', 'retry_message'):
    out.append('| %s | %d |' % (k, c[k]))
for k in sorted(x for x in c if x.startswith('loads_')):
    out.append('| BPF_PROG_LOAD calls = %s | %d |' % (k[6:], c[k]))
out += ['', 'differences: %d' % len(bad)] + ['* ' + b for b in bad]
open(sys.argv[1], 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
