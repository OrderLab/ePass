#!/usr/bin/env python3
"""guest side (root): python3 bpfrun.py PROG.bin TYPE [RUNS]  -- load raw bpf_insn bytes (as written by epass-load -o) with BPF_PROG_LOAD (GPL, no BTF),
then BPF_PROG_TEST_RUN it RUNS times (raw_tracepoint: no data, repeat 0). Prints: load ok/errno + verifier log tail, then one 'RUN retval=.. wall_ms=..' per run.
TYPE: raw_tp (17) | xdp (6) | socket (1). Refuses files whose name contains 'only0' (a loop whose only guard is may_goto +0: load-only program)."""
import ctypes, os, sys, struct, time
libc = ctypes.CDLL(None, use_errno=True)
SYS_bpf = 321
def bpf(cmd, attr):
    buf = ctypes.create_string_buffer(bytes(attr), len(attr))
    r = libc.syscall(SYS_bpf, cmd, buf, len(attr))
    return r, ctypes.get_errno(), buf.raw
path, typ = sys.argv[1], sys.argv[2]; runs = int(sys.argv[3]) if len(sys.argv) > 3 else 1
T = {'raw_tp': 17, 'xdp': 6, 'socket': 1}[typ]
code = bytearray(open(path, 'rb').read())
# map fds in ld_imm64 (src_reg 1/2) refer to the fds of the process that wrote the bytes: recreate one array map per distinct fd (value 4096 bytes) and patch
mapfds = {}
i = 0
while i < len(code):
    if code[i] == 0x18:
        src = code[i + 1] >> 4
        if src in (1, 2):
            old_fd = struct.unpack_from('<i', code, i + 4)[0]
            if old_fd not in mapfds:
                a = bytearray(64); struct.pack_into('<IIII', a, 0, 2, 4, 4096, 1)   # BPF_MAP_TYPE_ARRAY key 4 value 4096 max 1
                nfd, e, _ = bpf(0, a)
                mapfds[old_fd] = nfd
            struct.pack_into('<i', code, i + 4, mapfds[old_fd])
        i += 16
    else: i += 8
code = bytes(code)
n = len(code) // 8
ib = ctypes.create_string_buffer(code, len(code)); lic = ctypes.create_string_buffer(b'GPL'); log = ctypes.create_string_buffer(1 << 20)
attr = bytearray(128)
struct.pack_into('<IIQQIIQII', attr, 0, T, n, ctypes.addressof(ib), ctypes.addressof(lic), 1, len(log), ctypes.addressof(log), 0, 0)
fd, err, _ = bpf(5, attr)
lg = log.value.decode('latin1').splitlines()
print(f'LOAD fd={fd} errno={err} insns={n} maps={len(mapfds)}', ' | '.join(lg[-2:]) if fd < 0 else '')
if fd < 0: sys.exit(1)
if os.environ.get('HOLD'): time.sleep(float(os.environ['HOLD']))
if 'only0' in path: print('REFUSED to run a load-only program'); sys.exit(0)
din = ctypes.create_string_buffer(bytes(64), 64); dout = ctypes.create_string_buffer(256)
for i in range(runs):
    a = bytearray(128); struct.pack_into('<I', a, 0, fd)
    if typ in ('socket', 'xdp'):   # skb / xdp test run: 64 zero bytes of data in, repeat 1
        struct.pack_into('<IIQQI', a, 8, 64, 256, ctypes.addressof(din), ctypes.addressof(dout), 1)
    t0 = time.time(); r, err, raw = bpf(10, a); ms = (time.time() - t0) * 1000
    rv, dur = struct.unpack_from('<I', raw, 4)[0], struct.unpack_from('<I', raw, 36)[0]
    print(f'RUN rc={r} errno={err} retval={rv} duration_ns={dur} wall_ms={ms:.1f}')
