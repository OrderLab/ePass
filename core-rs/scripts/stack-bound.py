#!/usr/bin/env python3
"""Static stack bound of epass-core on x86-64 (the kernel runs it on a 16 KiB
stack).

Input: the object file of epass-core built for the kernel target, the
optimized LLVM IR of the same compilation (rustc --emit=obj=X,llvm-ir=Y), and
the object file(s) of the `core` library it calls. Output: the worst-case
stack depth from a root (epass_compile) with its path, the largest frames,
and an error for every violated limit.

  * Frame of a function: return address + pushed registers + the largest
    `sub $N, %rsp` (from the disassembly; llvm-objdump or GNU objdump).
  * Direct calls and tail calls: from the IR and the disassembly.
  * Indirect calls, from the IR. A virtual call loads its target from a
    vtable (`load ... !invariant.load` at a constant offset): it may reach
    every function at that offset of any vtable of the object whose
    parameter types match. Any other call through a pointer may reach every
    function whose address is taken outside a vtable (function-pointer
    tables, closures coerced to `fn`) with matching parameter types; when
    there is none, the call leaves the object (the host's C callbacks, whose
    stack belongs to the host, not to this bound).
  * `core` functions: their depth inside their own object (--core-obj).
    Functions that never return (panics) are not counted. Those that call
    through a pointer (core::fmt) call back into formatters (`fn(&T, &mut
    Formatter)`) and the output's `write_str`/`write_char`: a formatter
    calls back only the formatters it names itself (directly or through the
    vtables it names: the fields it formats); code that is not a formatter
    (it may pass on a `fmt::Arguments` built by its caller) may reach every
    formatter that some function names outside a vtable. A recursive type
    whose `Debug` formats itself would show as recursion.
  * memcpy, memmove, memset, memcmp and bcmp are the host's; give their stack
    with --assume NAME=BYTES.
  * A recursion whose depth the code bounds is allowed with --recursion
    REGEX=N: at most N activations of a matching function on one path.

Any other cycle in the call graph is recursion and an error, as are a frame of
variable size, a call into `core` the given objects do not have, and a
virtual call that reaches no function of the object.

usage: stack-bound.py OBJ IR [--core-obj OBJ ...] [--root epass_compile]
         [--max-frame N] [--max-depth N] [--recursion REGEX=N] [--assume SYM=N]
         [@FILE (more arguments, one per line: scripts/stack-bound.args)]
"""
import argparse
import collections
import os
import re
import shutil
import subprocess
import sys

CALL = {'call', 'callq'}
JMP = {'jmp', 'jmpq'}
PUSH = {'push', 'pushq'}
SUB = {'sub', 'subq'}
ADD = {'add', 'addq'}
INSN = re.compile(r'^\s*([0-9a-f]+):\s+([a-z][a-z0-9.]*)\s*(.*)$')
RELOC = re.compile(r'^\s*([0-9a-f]+):\s+(R_X86_64_\w+)\s+(\S+)')
FHDR = re.compile(r'^([0-9a-f]+) <(.+)>:$')
SECT = re.compile(r'^Disassembly of section (\S+):$')
TARGET = re.compile(r'<([^>]+)>')
NORETURN = re.compile(r'panicking|panic_|slice_index_fail|slice_end_index|slice_start_index|'
                      r'str_index_overflow|slice_error_fail|unwrap_failed|expect_failed|'
                      r'len_mismatch_fail|assert_failed|abort|rust_begin_unwind')
MEMFN = {'memcpy', 'memmove', 'memset', 'bcmp', 'memcmp'}
SYM = r'(?:[A-Za-z0-9_$.]+|"[^"]+")'


def tool(*names):
    env = os.environ.get('STACK_BOUND_' + names[-1].upper())
    if env:
        return env
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    sys.exit('stack-bound: none of %s found' % ', '.join(names))


def run(cmd):
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, text=True,
                          errors='replace').stdout


class Obj:
    """Functions of an object file: frame, direct calls, calls through a pointer."""

    def __init__(self, path):
        dis = run([tool('llvm-objdump', 'objdump'), '-d', '-r', '--no-show-raw-insn', path])
        self.funcs = {}
        at = {}
        sect, cur, last = None, None, None
        for line in dis.splitlines():
            m = SECT.match(line)
            if m:
                sect, cur = m.group(1), None
                continue
            m = FHDR.match(line)
            if m:
                cur = m.group(2)
                if cur.startswith('.L'):        # local label (patchable entry)
                    cur = None
                    continue
                self.funcs[cur] = {'push': set(), 'sub': 0, 'probe': 0, 'dyn': False,
                                   'calls': set(), 'ind': 0, 'insns': []}
                at[(sect, int(m.group(1), 16))] = cur
                last = None
                continue
            if cur is None:
                continue
            m = RELOC.match(line)
            if m:
                if last is not None:
                    last[2] = m.group(3)
                continue
            m = INSN.match(line)
            if m:
                last = [m.group(2), m.group(3).split('#')[0].strip(), None]
                self.funcs[cur]['insns'].append(last)
        # aliases: several symbols at one address
        out = run([tool('llvm-readelf', 'readelf'), '-s', '-W', path])
        byaddr = collections.defaultdict(list)
        for line in out.splitlines():
            p = line.split()
            if len(p) >= 8 and p[3] == 'FUNC' and p[6].isdigit():
                byaddr[(p[6], int(p[1], 16))].append(p[7])
        self.alias = {}
        for names in byaddr.values():
            real = [n for n in names if n in self.funcs]
            for n in names:
                if real and n not in self.funcs:
                    self.alias[n] = real[0]
        for name, f in self.funcs.items():
            self._scan(name, f, at)

    def _scan(self, name, f, at):
        for op, a, r in f.pop('insns'):
            if op in PUSH and a.startswith('%'):
                f['push'].add(a)
            elif (op in SUB or op in ADD) and re.search(r',\s*%rsp$', a):
                v = a.split(',')[0].strip()
                if not v.startswith('$'):
                    f['dyn'] = True
                    continue
                n = int(v[1:], 0)
                if op in ADD:
                    n = -n if n < 0 else ((1 << 64) - n if n >= 1 << 63 else 0)
                if n == 0x1000:
                    f['probe'] += n
                f['sub'] = max(f['sub'], n)
            elif op in CALL or op in JMP:
                tgt = None
                if a.startswith('*'):
                    f['ind'] += 1
                    continue
                if r:
                    s = re.sub(r'[-+]0x[0-9a-f]+$', '', r)
                    if s.startswith('.text'):
                        add = re.search(r'([-+]0x[0-9a-f]+)$', r)
                        off = int(add.group(1), 16) if add else 0
                        tgt = at.get((s, off + 4)) or at.get((s, off))
                    else:
                        tgt = s
                else:
                    m = TARGET.search(a)
                    if m and '+0x' not in m.group(1):
                        tgt = m.group(1)
                if not tgt or tgt == name or tgt.startswith('.') or tgt == '__x86_return_thunk':
                    continue
                if tgt.startswith('__x86_indirect_thunk'):
                    f['ind'] += 1
                else:
                    f['calls'].add(tgt)
        f['frame'] = 8 + 8 * len(f['push']) + (f['sub'] + f['probe'] if f['probe'] else f['sub'])

    def name(self, n):
        return self.alias.get(n, n)


def split_top(s):
    """Split at commas outside brackets."""
    out, depth, cur = [], 0, []
    for ch in s:
        if ch in '([{<':
            depth += 1
        elif ch in ')]}>':
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if ''.join(cur).strip():
        out.append(''.join(cur).strip())
    return out


def arg_type(a):
    a = a.strip()
    if a[:1] in '{[<':
        close = {'{': '}', '[': ']', '<': '>'}[a[0]]
        depth = 0
        for i, ch in enumerate(a):
            if ch in '{[<':
                depth += 1
            elif ch in '}]>':
                depth -= 1
                if depth == 0:
                    return re.sub(r'\s+', ' ', a[:i + 1])
        return a
    return a.split()[0] if a else ''


def paren_args(line, start):
    """Text inside the parentheses that open at line[start]."""
    depth = 0
    for i in range(start, len(line)):
        if line[i] == '(':
            depth += 1
        elif line[i] == ')':
            depth -= 1
            if depth == 0:
                return line[start + 1:i]
    return line[start + 1:]


def type_size(t):
    t = t.strip()
    m = re.match(r'\[(\d+) x i8\]$', t)
    if m:
        return int(m.group(1))
    return {'ptr': 8, 'i64': 8, 'i32': 4, 'i16': 2, 'i8': 1}.get(t)


def unq(name):
    return name[1:-1] if name.startswith('"') else name


class IR:
    """Calls and address-taken functions from optimized LLVM IR."""
    CALLRE = re.compile(r'\b(?:call|invoke)\b(.*?)\s([@%]' + SYM + r')\(')

    def __init__(self, path):
        self.params = {}            # function -> tuple of parameter types
        self.direct = collections.defaultdict(set)
        self.vcalls = collections.defaultdict(list)    # fn -> [(offset, params)]
        self.pcalls = collections.defaultdict(list)    # fn -> [params]
        self.slot = collections.defaultdict(set)       # offset -> vtable functions
        self.vtfuncs = set()
        self.plain = set()                             # address taken outside vtables
        self.alias = {}
        self.refs = collections.defaultdict(set)       # fn -> functions/globals it names
        self.gcontent = collections.defaultdict(set)   # global -> functions in it
        lines = open(path, errors='replace').read().splitlines()
        for line in lines:
            m = re.match(r'^(define|declare)\b.*?@(' + SYM + r')\(', line)
            if m:
                i = line.index('@' + m.group(2) + '(') + len(m.group(2)) + 1
                name = unq(m.group(2))
                self.params[name] = tuple(arg_type(a) for a in split_top(paren_args(line, i))
                                          if a.strip() != '...')
            m = re.match(r'^@(' + SYM + r') = .*\balias\b.*, ptr @(' + SYM + r')', line)
            if m:
                self.alias[unq(m.group(1))] = unq(m.group(2))
        cur = None
        loads, geps = {}, {}
        for line in lines:
            if line.startswith('@'):
                self._global(line)
                continue
            m = re.match(r'^define\b.*?@(' + SYM + r')\(', line)
            if m:
                cur = unq(m.group(1))
                loads, geps = {}, {}
                continue
            if cur is None:
                continue
            if line.startswith('}'):
                cur = None
                continue
            m = re.match(r'^\s*(%' + SYM + r') = load ptr, ptr (%' + SYM + r')(.*)$', line)
            if m:
                loads[m.group(1)] = (m.group(2), '!invariant.load' in m.group(3))
            m = re.match(r'^\s*(%' + SYM + r') = getelementptr (?:inbounds )?(?:nuw )?i8, ptr (%' + SYM +
                         r'), i64 (-?\d+)', line)
            if m:
                geps[m.group(1)] = (m.group(2), int(m.group(3)))
            callee = None
            m = self.CALLRE.search(line)
            if m:
                callee = m.group(2)
                i = m.end() - 1
                args = tuple(arg_type(a) for a in split_top(paren_args(line, i)))
                if callee.startswith('@'):
                    n = self.alias.get(unq(callee[1:]), unq(callee[1:]))
                    if not n.startswith('llvm.'):
                        self.direct[cur].add(n)
                else:
                    ld = loads.get(callee)
                    if ld and ld[1]:
                        base = ld[0]
                        off = geps[base][1] if base in geps else 0
                        self.vcalls[cur].append((off, args))
                    else:
                        self.pcalls[cur].append(args)
            for t in re.findall(r'@(' + SYM + r')', line):
                if callee and '@' + t == callee:
                    callee = None       # the first occurrence is the callee
                    continue
                t = unq(t)
                t = self.alias.get(t, t)
                self.refs[cur].add(t)
                if t in self.params:
                    self.plain.add(t)

    def _global(self, line):
        m = re.match(r'^@(' + SYM + r') = .*?constant <\{ (.*?) \}> <\{ (.*) \}>', line)
        refs = [unq(r) for r in re.findall(r'ptr @(' + SYM + r')', line)]
        gname = unq(re.match(r'^@(' + SYM + r')', line).group(1))
        for t in refs:
            self.gcontent[gname].add(self.alias.get(t, t))
        if not m:
            for t in refs:
                self.plain.add(self.alias.get(t, t))
            return
        types = split_top(m.group(2))
        vals = split_top(m.group(3))
        vt = unq(m.group(1)).startswith('vtable')
        off = 0
        for t, v in zip(types, vals):
            mm = re.match(r'ptr @(' + SYM + r')', v)
            if mm:
                fn = unq(mm.group(1))
                fn = self.alias.get(fn, fn)
                if vt:
                    self.slot[off].add(fn)
                    self.vtfuncs.add(fn)
                else:
                    self.plain.add(fn)
            sz = type_size(t)
            if sz is None:
                vt = False      # unknown layout: count everything as plain
                for r in re.findall(r'ptr @(' + SYM + r')', v):
                    r = unq(r)
                    self.plain.add(self.alias.get(r, r))
                sz = 8
            off += sz


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0], fromfile_prefix_chars='@')
    # @FILE: one argument per line; blank lines and '#' comments are skipped
    ap.convert_arg_line_to_args = lambda line: [] if not line.strip() or line.lstrip().startswith('#') else [line.strip()]
    ap.add_argument('obj')
    ap.add_argument('ir')
    ap.add_argument('--core-obj', action='append', default=[])
    ap.add_argument('--root', default='epass_compile')
    ap.add_argument('--max-frame', type=int, default=0)
    ap.add_argument('--max-depth', type=int, default=0)
    ap.add_argument('--recursion', action='append', default=[],
                    help='REGEX=N: a function matching REGEX is active at most N times on a path')
    ap.add_argument('--top', type=int, default=15)
    ap.add_argument('--assume', action='append', default=[])
    ap.add_argument('--path-only', action='store_true')
    args = ap.parse_args()

    obj = Obj(args.obj)
    ir = IR(args.ir)
    funcs = obj.funcs
    exts = [Obj(p) for p in args.core_obj]
    assume = {k: int(v) for k, v in (a.split('=') for a in args.assume)}
    bounds = [(re.compile(k), int(v)) for k, v in (a.rsplit('=', 1) for a in args.recursion)]
    errors, notes = [], []
    missing_ir = [n for n in funcs if n not in ir.params and ir.alias.get(n) not in ir.params]
    if missing_ir:
        errors.append('%d functions of the object are not in the IR (e.g. %s): object and IR differ'
                      % (len(missing_ir), missing_ir[0]))

    def params(f):
        return ir.params.get(f, ir.params.get(ir.alias.get(f, f)))

    # formatting callbacks: core::fmt calls the output's write_str/write_char
    # (writer) and the formatters of the values it formats (fn(&T, &mut
    # Formatter)); a formatter passed to core::fmt by a function is one the
    # function names (directly or through a vtable it names); an
    # fmt::Arguments may be built further up, so a function that is not a
    # formatter itself may reach every formatter named outside a vtable.
    def is_fmtfn(f):
        return f in funcs and params(f) == ('ptr', 'ptr')
    writer = {f for f in ir.vtfuncs if f in funcs and params(f) in (('ptr', 'ptr', 'i64'), ('ptr', 'i32'))}
    formatters = {f for f in ir.vtfuncs if is_fmtfn(f)}
    fmt_top = set()
    for n in funcs:
        for t in ir.refs.get(n, ()):
            if is_fmtfn(t) and t not in ir.direct.get(n, ()):
                fmt_top.add(t)
    formatters |= fmt_top

    def fmt_refs(n):
        out = set()
        for t in ir.refs.get(n, ()):
            for u in (ir.gcontent[t] if t in ir.gcontent else {t}):
                if is_fmtfn(u):
                    out.add(u)
        return out

    def callbacks(n):
        cb = writer | fmt_refs(n)
        if n not in formatters:
            cb |= fmt_top
        return cb

    in_ffi = re.compile(r'_10epass_core3ffi')
    host_calls = collections.Counter()
    unresolved = collections.defaultdict(list)
    edges = {}
    for n, f in funcs.items():
        e = set(obj.name(c) for c in f['calls']) | ir.direct.get(n, set())
        for off, ps in ir.vcalls.get(n, ()):
            t = [g for g in ir.slot.get(off, ()) if params(g) == ps]
            if not t:
                unresolved[n].append('virtual call at offset %d %s' % (off, ps))
            e |= set(t)
        for ps in ir.pcalls.get(n, ()):
            # a function pointer of the C ABI (ffi) is a host callback;
            # elsewhere a pointer call may also be a virtual call whose
            # vtable load was merged (no !invariant.load)
            t = [] if in_ffi.search(n) else [g for g in ir.plain | ir.vtfuncs if params(g) == ps and g in funcs]
            if not t:
                host_calls[n] += 1
            e |= set(t)
        edges[n] = e

    ext_memo = {}

    def ext_depth(n, seen=frozenset()):
        """(depth inside its object, calls through a pointer) of a function of core."""
        if NORETURN.search(n):
            return 0, False
        if n in assume:
            return assume[n], False
        for o in exts:
            nn = o.name(n)
            if nn in o.funcs:
                break
        else:
            errors.append(('no stack allowance for %s (--assume %s=BYTES)' % (n, n)) if n in MEMFN
                          else 'external %s not found in any --core-obj' % n)
            return 0, False
        if (id(o), nn) in ext_memo:
            return ext_memo[(id(o), nn)]
        f = o.funcs[nn]
        best, cb = 0, f['ind'] > 0
        for c in f['calls']:
            c = o.name(c)
            if c in seen or c == nn:
                continue
            if c not in o.funcs and c not in MEMFN and c not in assume and not NORETURN.search(c):
                continue
            d, ccb = ext_depth(c, seen | {nn})
            best, cb = max(best, d), cb or ccb
        ext_memo[(id(o), nn)] = (f['frame'] + best, cb)
        return ext_memo[(id(o), nn)]

    def bound_of(n):
        for r, v in bounds:
            if r.search(n):
                return v
        return None

    sys.setrecursionlimit(100000)
    memo, onstack, cycles, used_bounds = {}, set(), set(), set()

    def depth(n, budget):
        """Worst depth below and including n. budget: remaining activations
        of the bounded recursive functions on the path (sorted tuple)."""
        key = (n, budget)
        if key in memo:
            return memo[key]
        if n not in funcs:
            return ext_depth(n)[0], [(ext_depth(n)[0], n + ' (core)')]
        b = bound_of(n)
        if b is not None:
            bd = dict(budget)
            left = bd.get(n, b)
            if left <= 0:
                used_bounds.add(n)
                return 0, [(0, n + ' (recursion limit)')]
            bd[n] = left - 1
            budget = tuple(sorted(bd.items()))
        if key in onstack:
            cycles.add(n)
            return 0, [(0, n + ' (recursion)')]
        onstack.add(key)
        best, path = 0, []
        for c in sorted(edges[n]):
            if c == n and b is None:
                cycles.add(n)
                continue
            if c in funcs:
                d, p = depth(c, budget)
            else:
                d, cb = ext_depth(c)
                p = [(d, c + ' (core)')]
                if cb:
                    cd, cp = 0, []
                    for t in sorted(callbacks(n)):
                        td, tp = depth(t, budget)
                        if td > cd:
                            cd, cp = td, tp
                    d, p = d + cd, p + cp
            if d > best:
                best, path = d, p
        onstack.discard(key)
        fr = funcs[n]['frame']
        memo[key] = (fr + best, [(fr, n)] + path)
        return memo[key]

    root = args.root
    if root not in funcs:
        sys.exit('stack-bound: root %s not in %s' % (root, args.obj))
    total, path = depth(root, ())
    reach, todo = set(), [root]
    while todo:
        n = todo.pop()
        if n in reach or n not in funcs:
            continue
        reach.add(n)
        todo.extend(edges[n])
        if any(c not in funcs and ext_depth(c)[1] for c in edges[n]):
            todo.extend(callbacks(n))
    frames = sorted(((funcs[n]['frame'], n) for n in reach), reverse=True)

    print('object %s: %d functions, %d reachable from %s; %d vtable functions, %d formatters, %d writers'
          % (os.path.basename(args.obj), len(funcs), len(reach), root, len(ir.vtfuncs), len(formatters), len(writer)))
    print('worst-case stack below %s: %d bytes' % (root, total))
    for fr, n in path:
        print('  %6d  %s' % (fr, n[:170]))
    if not args.path_only:
        print('largest frames reachable from %s:' % root)
        for fr, n in frames[:args.top]:
            print('  %6d  %s' % (fr, n[:170]))
        hc = sorted(n for n in host_calls if n in reach)
        print('calls through a pointer that leave the object (host callbacks): %d sites in %d functions'
              % (sum(host_calls[n] for n in hc), len(hc)))
        for n in hc:
            print('    %s' % n[:170])
        rec = sorted(n for n in reach if bound_of(n) is not None)
        print('bounded recursion (activations per path): %d functions' % len(rec))
        for n in rec:
            print('  %3d x %5d  %s' % (bound_of(n), funcs[n]['frame'], n[:150]))
    for n in sorted(reach):
        if funcs[n]['dyn']:
            errors.append('variable-size frame: %s' % n)
        if funcs[n]['probe']:
            print('note: stack probes in %s (frame counted as %d)' % (n, funcs[n]['frame']))
        for u in unresolved.get(n, ()):
            errors.append('%s in %s reaches no function' % (u, n))
    for c in sorted(cycles):
        errors.append('recursion through %s' % c)
    if args.max_frame:
        for fr, n in frames:
            if fr > args.max_frame:
                errors.append('frame %d > %d: %s' % (fr, args.max_frame, n))
    if args.max_depth and total > args.max_depth:
        errors.append('worst-case stack %d > budget %d' % (total, args.max_depth))
    for e in sorted(set(errors)):
        print('error: ' + e)
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
