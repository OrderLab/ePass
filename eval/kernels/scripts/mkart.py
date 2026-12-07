#!/usr/bin/env python3
# usage: python3 -I mkart.py <series> ; writes $EVAL_KART/<series>/{helpers.txt,kfuncs.txt}
# helpers: parsed from include/uapi/linux/bpf.h (___BPF_FUNC_MAPPER). kfuncs: source-level scan of
# BTF_ID_FLAGS(func, ...) inside BTF_KFUNCS_START/BTF_SET8_START sets, with a column saying whether the function is present
# as FUNC in the built vmlinux BTF (= compiled into this configuration).
import os, re, subprocess, sys

def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v

ver = sys.argv[1]
full = {'6.12': env('EVAL_KVER_6_12'), '6.6': env('EVAL_KVER_6_6'), '6.18': env('EVAL_KVER_6_18')}.get(ver, ver)
src = f"{env('EVAL_KSRC')}/linux-{full}"
art = f"{env('EVAL_KART')}/{ver}"
build = f"{env('EVAL_KBUILD')}/{ver}"
# helpers
txt = open(f'{src}/include/uapi/linux/bpf.h').read()
m = re.search(r'#define __BPF_FUNC_MAPPER\(FN, ctx\.\.\.\)(.*?)\n\n', txt, re.S) or re.search(r'#define ___BPF_FUNC_MAPPER\(FN, ctx\.\.\.\)(.*?)\n\n', txt, re.S)
names = re.findall(r'FN\((\w+),\s*(\d+)', m.group(1))
with open(f'{art}/helpers.txt', 'w') as f:
    f.write(f'# BPF helpers of Linux {full} (id name), from include/uapi/linux/bpf.h ___BPF_FUNC_MAPPER\n')
    for n, i in names:
        f.write(f'{i} bpf_{n}\n')
# kfuncs
btf = subprocess.run([env('EVAL_BPFTOOL'), 'btf', 'dump', 'file', f'{build}/vmlinux', 'format', 'raw'],
                     capture_output=True, text=True, check=True).stdout
funcs = set(re.findall(r"FUNC '([^']+)' type_id", btf))
rows = []
for root, dirs, files in os.walk(src):
    # skip Documentation/tools/samples/arch other than x86
    rel = os.path.relpath(root, src)
    if rel.startswith(('Documentation', 'tools', 'samples', 'scripts')) or rel.startswith('arch') and not rel.startswith('arch/x86'):
        dirs[:] = []
        continue
    for fn in files:
        if not fn.endswith(('.c', '.h')):
            continue
        p = os.path.join(root, fn)
        try:
            data = open(p, errors='replace').read()
        except OSError:
            continue
        if 'BTF_ID_FLAGS(func' not in data:
            continue
        cur = '?'
        for line in data.splitlines():
            a = re.search(r'BTF_(?:KFUNCS|SET8)_START\((\w+)\)', line)
            if a:
                cur = a.group(1)
            b = re.search(r'BTF_ID_FLAGS\(func,\s*(\w+)(?:,\s*([^)]*))?\)', line)
            if b:
                flags = (b.group(2) or '').replace(' ', '')
                rows.append((b.group(1), flags, cur, os.path.relpath(p, src), b.group(1) in funcs))
rows = sorted(set(rows))
with open(f'{art}/kfuncs.txt', 'w') as f:
    f.write(f'# kfunc registrations found in Linux {full} source (BTF_ID_FLAGS(func,...) in kfunc sets)\n')
    f.write('# columns: name<TAB>flags<TAB>set<TAB>file<TAB>in_vmlinux_BTF (yes = compiled into this config)\n')
    for r in rows:
        f.write('\t'.join([r[0], r[1] or '-', r[2], r[3], 'yes' if r[4] else 'no']) + '\n')
print(ver, 'helpers', len(names), 'kfunc rows', len(rows), 'in BTF', sum(1 for r in rows if r[4]), 'distinct', len({r[0] for r in rows}))
