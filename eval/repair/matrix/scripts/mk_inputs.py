#!/usr/bin/env python3
"""Generate the test-run inputs: packets (XDP/TC/socket filter/flow dissector), raw-tracepoint and syscall contexts, sk_lookup contexts.
usage: mk_inputs.py <outdir>   -> packets.txt rawtp.txt syscall.txt sklookup.txt (one hex blob per line)"""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


EVAL_ROOT = env("EVAL_ROOT")
OUT_MATRIX = _os.path.join(env("EVAL_RAW"), "repair", "matrix")      # everything this script writes (results/, results/raw/)
MATRIX_DIR = env("EVAL_MATRIX_DIR", _os.path.join(EVAL_ROOT, "corpus", "matrix"))    # known-good list, rejection table
MATRIX66_DIR = env("EVAL_MATRIX66_DIR", _os.path.join(MATRIX_DIR, "results-6.6"))

import struct, sys, os, random

random.seed(20261201)
def mac(n): return bytes([0x02, 0, 0, 0, 0, n])
def ip4(src, dst, proto, payload, ttl=64, ihl=5, frag=0, tos=0, opts=b""):
    ihl = 5 + len(opts) // 4
    hdr = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, tos, 20 + len(opts) + len(payload), 0x1234, frag, ttl, proto, 0, src, dst) + opts
    s = sum(struct.unpack("!%dH" % (len(hdr) // 2), hdr)); s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    hdr = hdr[:10] + struct.pack("!H", (~s) & 0xffff) + hdr[12:]
    return hdr + payload
def ip6(src, dst, nh, payload, hop=64):
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), nh, hop, src, dst) + payload
def tcp(sp, dp, flags=0x02, payload=b"", off=5, win=1024):
    return struct.pack("!HHIIBBHHH", sp, dp, 1000, 0, off << 4, flags, win, 0, 0) + b"\0" * ((off - 5) * 4) + payload
def udp(sp, dp, payload=b""): return struct.pack("!HHHH", sp, dp, 8 + len(payload), 0) + payload
def icmp(t, c, payload=b"\0" * 8): return struct.pack("!BBHI", t, c, 0, 0) + payload
def icmp6(t, c, payload=b"\0" * 8): return struct.pack("!BBHI", t, c, 0, 0) + payload
def eth(dst, src, et, payload): return dst + src + struct.pack("!H", et) + payload
def vlan(vid, et, payload, pcp=0): return struct.pack("!HH", (pcp << 13) | vid, et) + payload

A = bytes([10, 0, 0, 1]); B = bytes([10, 0, 0, 2]); C = bytes([192, 168, 1, 77])
A6 = bytes([0x20, 0x01, 0xd, 0xb8] + [0] * 11 + [1]); B6 = bytes([0x20, 0x01, 0xd, 0xb8] + [0] * 11 + [2])
pk = []
def add(b): pk.append(b)
for sp, dp in ((1234, 80), (40000, 443), (53, 53), (22, 22), (0, 0), (65535, 8080)):
    add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 6, tcp(sp, dp))))
for fl in (0x10, 0x11, 0x04, 0x18, 0x02, 0x12, 0x29):
    add(eth(mac(1), mac(2), 0x0800, ip4(A, C, 6, tcp(5555, 80, fl, b"hello world"))))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 17, udp(1234, 53, b"\x12\x34" * 12))))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 17, udp(67, 68, b"\0" * 40))))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 17, udp(4789, 4789, b"\x08\0\0\0\0\0\x01\0" + b"\0" * 20))))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 1, icmp(8, 0))))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 1, icmp(0, 0))))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 1, icmp(3, 4, b"\0" * 28))))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 6, tcp(1, 2), ttl=1)))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 6, tcp(1, 2), frag=0x2000)))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 6, tcp(1, 2), frag=0x00b9)))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 6, tcp(1, 2, 0x02, off=8), opts=b"\x01\x01\x01\x00")))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 47, b"\0" * 24)))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 4, ip4(B, C, 6, tcp(7, 8)))))
add(eth(mac(1), mac(2), 0x86dd, ip6(A6, B6, 6, tcp(1234, 80))))
add(eth(mac(1), mac(2), 0x86dd, ip6(A6, B6, 17, udp(53, 1234, b"abcdefgh"))))
add(eth(mac(1), mac(2), 0x86dd, ip6(A6, B6, 58, icmp6(128, 0))))
add(eth(mac(1), mac(2), 0x86dd, ip6(A6, B6, 58, icmp6(135, 0, b"\0" * 20))))
add(eth(mac(1), mac(2), 0x86dd, ip6(A6, B6, 0, b"\x06\x00\x01\x04\0\0\0\0" + tcp(1, 2))))
add(eth(mac(1), mac(2), 0x8100, vlan(100, 0x0800, ip4(A, B, 6, tcp(1, 80)))))
add(eth(mac(1), mac(2), 0x8100, vlan(4011, 0x0800, ip4(A, B, 17, udp(1, 2)))))
add(eth(mac(1), mac(2), 0x88a8, vlan(5, 0x8100, vlan(7, 0x86dd, ip6(A6, B6, 6, tcp(1, 2))))))
add(eth(mac(1), mac(2), 0x0806, struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, mac(2), A, b"\0" * 6, B)))
add(eth(b"\xff" * 6, mac(2), 0x0800, ip4(A, bytes([255, 255, 255, 255]), 17, udp(68, 67, b"\0" * 32))))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 6, tcp(1, 2)))[:14])           # only the Ethernet header
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 6, tcp(1, 2)))[:20])
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 6, tcp(1, 2)))[:34])
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 6, tcp(1, 2)))[:44])
add(eth(mac(1), mac(2), 0x86dd, ip6(A6, B6, 6, tcp(1, 2)))[:50])
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 6, tcp(80, 81, 0x10, b"x" * 1200))))
add(eth(mac(1), mac(2), 0x0800, ip4(A, B, 17, udp(9, 9, bytes(random.randrange(256) for _ in range(300))))))
for n in (60, 74, 98, 130):
    add(bytes(random.randrange(256) for _ in range(n)))
open(os.path.join(sys.argv[1], "packets.txt"), "w").write("\n".join(p.hex() for p in pk) + "\n")

def ctxs(n, size):
    out = [bytes(size), b"\xff" * size]
    for k in range(n - 2):
        words = [random.choice((0, 1, 2, 3, 6, 17, 80, 0x7fffffff, 0xffffffff, random.getrandbits(64))) for _ in range(size // 8)]
        out.append(b"".join(struct.pack("<Q", w) for w in words))
    return out
open(os.path.join(sys.argv[1], "rawtp.txt"), "w").write("\n".join(c.hex() for c in ctxs(10, 96)) + "\n")
open(os.path.join(sys.argv[1], "syscall.txt"), "w").write("\n".join(c.hex() for c in ctxs(10, 128)) + "\n")
sk = []
for fam, proto, rip, lip, rp, lp in ((2, 6, 0x0100000a, 0x0200000a, 1234, 80), (2, 17, 0x0100000a, 0x0200000a, 53, 53), (10, 6, 1, 2, 4000, 443), (2, 6, 0, 0, 0, 0), (2, 6, 0x0100007f, 0x0100007f, 7007, 7008), (10, 17, 5, 6, 1, 2)):
    ip6r = struct.pack("<4I", 0x20010db8, 0, 0, rip) if fam == 10 else bytes(16)
    ip6l = struct.pack("<4I", 0x20010db8, 0, 0, lip) if fam == 10 else bytes(16)
    c = struct.pack("<Q", 0) + struct.pack("<IIII", fam, proto, rip if fam == 2 else 0, 0)[:16]
    c = struct.pack("<QIII", 0, fam, proto, rip if fam == 2 else 0) + ip6r + struct.pack("<HHI", rp, 0, lip if fam == 2 else 0) + ip6l + struct.pack("<II", lp, 0)
    c = c + bytes(72 - len(c)) if len(c) < 72 else c[:72]
    sk.append(c)
open(os.path.join(sys.argv[1], "sklookup.txt"), "w").write("\n".join(c.hex() for c in sk) + "\n")
print(len(pk), "packets")
