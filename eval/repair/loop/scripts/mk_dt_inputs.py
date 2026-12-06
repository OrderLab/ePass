#!/usr/bin/env python3
"""mk_dt_inputs.py: inputs for the no-oracle differential test (runprog format: DATAHEX CTXHEX BSSHEX per line).
test_tc_dtime (tc): Ethernet + IPv4/IPv6 + TCP/UDP packets from the source or the destination namespace address of the
selftest (172.16.1.100 / 172.16.2.100, ::1:dead:beef:cafe / ::2:dead:beef:cafe), port 50000 + test, for every value of
the .bss variable `test` (0..12 and 0xffffffff), and skb->tstamp in {0, the three magics}; plus non-test packets.
.bss layout of the source: dtimes[10][7] u32 (0..280), errs[10][7] u32 (280..560), test u32 (560).
softirqs (raw_tp softirq_exit): ctx = vec_nr (u64) 0..15 and large values; .bss zero."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


EVAL_ROOT = env("EVAL_ROOT")
LOOP_WORK = _os.path.join(env("EVAL_RAW"), "repair", "loop")
_os.makedirs(LOOP_WORK, exist_ok=True)
_os.chdir(LOOP_WORK)       # the scripts use the relative directories stage/ raw/ work/ results/ below this directory
OBJROOT = env("EVAL_OBJS")

import struct
def csum(b):
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b + (b'\0' if len(b) % 2 else b'')))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff
def pkt(v6, proto, sa, da, sport, dport):
    eth = b'\x02' * 6 + b'\x04' * 6 + (b'\x86\xdd' if v6 else b'\x08\x00')
    if proto == 6: l4 = struct.pack('!HHIIBBHHH', sport, dport, 1, 0, 0x50, 0x02, 8192, 0, 0)
    else: l4 = struct.pack('!HHHH', sport, dport, 8 + 4, 0) + b'abcd'
    if v6:
        ip = struct.pack('!IHBB', 0x60000000, len(l4), proto, 64) + sa + da
    else:
        h = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, sa, da)
        ip = h[:10] + struct.pack('!H', csum(h)) + h[12:]
    return eth + ip + l4
V4 = {1: bytes([172, 16, 1, 100]), 2: bytes([172, 16, 2, 100])}
V6 = {1: bytes(9) + b'\x01\xde\xad\xbe\xef\xca\xfe', 2: bytes(9) + b'\x02\xde\xad\xbe\xef\xca\xfe'}
OTHER4, OTHER6 = bytes([10, 0, 0, 1]), bytes(15) + b'\x09'
MAGIC = [0, 0x0b9fbeef, 0x1b9fbeef, 0x2b9fbeef]
def ctx(tstamp):
    c = bytearray(192); struct.pack_into('<Q', c, 152, tstamp); return c.hex()
def bss(test):
    b = bytearray(564); struct.pack_into('<I', b, 560, test); return b.hex()
lines = []
for test in list(range(13)) + [0xffffffff]:
    port = (50000 + test) & 0xffff
    for v6 in (False, True):
        for proto in (6, 17):
            for ns in (1, 2):
                A = V6 if v6 else V4
                sa, da = A[ns], A[3 - ns]
                sp, dp = (12345, port) if ns == 1 else (port, 12345)
                p = pkt(v6, proto, sa, da, sp, dp).hex()
                for ts in MAGIC:
                    lines.append(f'{p} {ctx(ts)} {bss(test)}')
    # not test traffic: other source address, other port, ARP
    lines.append(f'{pkt(False, 6, OTHER4, V4[2], 12345, port).hex()} {ctx(0)} {bss(test)}')
    lines.append(f'{pkt(True, 17, OTHER6, V6[2], 12345, port).hex()} {ctx(0)} {bss(test)}')
    lines.append(f'{pkt(False, 6, V4[1], V4[2], 12345, (port + 1) & 0xffff).hex()} {ctx(0)} {bss(test)}')
    lines.append(f"{(b'\\xff' * 6 + b'\\x02' * 6 + b'\\x08\\x06' + bytes(28)).hex()} {ctx(0)} {bss(test)}")
open('stage/dt_inputs_tc.txt', 'w').write('\n'.join(lines) + '\n')
sl = []
for v in list(range(16)) + [255, 1 << 31, (1 << 64) - 1]:
    sl.append(f'- {struct.pack("<Q", v).hex()} {bytes(960).hex()}')
open('stage/dt_inputs_rawtp.txt', 'w').write('\n'.join(sl) + '\n')
print(len(lines), 'tc inputs;', len(sl), 'raw_tp inputs')
