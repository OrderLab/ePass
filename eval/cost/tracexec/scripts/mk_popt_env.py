#!/usr/bin/env python3
"""mk_popt_env.py <tune.csv> <outdir> : one env file per label with LIBBPF_EPASS_POPT_<prog> for the programs that were tuned and accepted"""
import csv, sys, os
rows = list(csv.DictReader(open(sys.argv[1]), delimiter='\t'))
os.makedirs(sys.argv[2], exist_ok=True)
by = {}
for r in rows: by.setdefault(r['label'], []).append(r)
for lab, rs in by.items():
    with open(os.path.join(sys.argv[2], lab + '.env'), 'w') as f:
        # the measured runs used the lifter option `trustframe` of the measured build (EVAL_EPASS_GOPT=trustframe); the repository has no such option, so the default is empty
        gopt = os.environ.get('EVAL_EPASS_GOPT', '')
        f.write('export LIBBPF_ENABLE_EPASS=1\n' + ('export LIBBPF_EPASS_GOPT=%s\n' % gopt if gopt else ''))
        for r in rs:
            if r.get('best_ok') == '1' and r['popt']:
                assert "'" not in r['popt']
                f.write("export LIBBPF_EPASS_POPT_%s='%s'\n" % (r['prog'], r['popt']))
            else:
                # tuner found nothing better than the baseline: use its baseline popt (the driver default '!phi')
                f.write("export LIBBPF_EPASS_POPT_%s='!phi'\n" % r['prog'])
