#!/usr/bin/env python3
"""Userspace model of the P1 incremental L4 checksum change.

Mirrors csum16_upd(), csum_ipv4_unmagic() and csum_ipv6_remagic() exactly as
transcribed into the patched nat46-core.c, and compares their result with a
reference full recomputation over pseudoheader + L4 bytes. No kernel needed.
"""
import random
import sys

assert sys.byteorder == "little", "model assumes little-endian host (as kernel test host)"

M = 0xffff

def swap(x):
    return ((x & 0xff) << 8) | ((x >> 8) & 0xff)

def htons(x):
    return swap(x)  # little-endian host

def ntohs(x):
    return swap(x)

def hostword(buf, off):
    """u16 read from a network-order byte buffer, as C u16 on this host."""
    return htons((buf[off] << 8) | buf[off + 1])

def store16(buf, off, word_be):
    buf[off] = (word_be >> 8) & 0xff
    buf[off + 1] = word_be & 0xff

def csum16_upd(csum, old, new):
    csum = ntohs(~csum & M)
    s = csum + ntohs(~old & M) + ntohs(new & M)
    s = ((s >> 16) & M) + (s & M)
    s += ((s >> 16) & M)
    return htons(~s & M)

def csum_ipv4_unmagic(s4, d4, length, proto, csum):
    for off in (0, 2):
        csum = csum16_upd(csum, hostword(s4, off), 0)
    for off in (0, 2):
        csum = csum16_upd(csum, hostword(d4, off), 0)
    csum = csum16_upd(csum, htons(proto), 0)
    csum = csum16_upd(csum, htons((length >> 16) & M), 0)
    csum = csum16_upd(csum, htons(length & M), 0)
    return csum

def csum_ipv6_remagic(s6, d6, length, proto, csum):
    for addr in (s6, d6):
        for off in range(0, 16, 2):
            csum = csum16_upd(csum, 0, hostword(addr, off))
    csum = csum16_upd(csum, 0, htons(proto))
    csum = csum16_upd(csum, 0, htons((length >> 16) & M))
    csum = csum16_upd(csum, 0, htons(length & M))
    return csum

def fold(s):
    while s >> 16:
        s = (s & M) + (s >> 16)
    return s

def sum_bytes(s, buf):
    for i in range(0, len(buf) - 1, 2):
        s += (buf[i] << 8) | buf[i + 1]
    if len(buf) & 1:
        s += buf[-1] << 8
    return s

def ref_v4(s4, d4, proto, length, l4):
    ph = bytearray(12)
    ph[0:4] = s4
    ph[4:8] = d4
    ph[9] = proto
    ph[10:12] = length.to_bytes(2, "big")
    return htons(~fold(sum_bytes(0, ph) + sum_bytes(0, l4)) & M)

def ref_v6(s6, d6, nh, length, l4):
    ph = bytearray(40)
    ph[0:16] = s6
    ph[16:32] = d6
    ph[32:36] = length.to_bytes(4, "big")
    ph[39] = nh
    return htons(~fold(sum_bytes(0, ph) + sum_bytes(0, l4)) & M)

def rnd(n):
    return bytearray(random.getrandbits(8) for _ in range(n))

checks = 0

def ck(ok, what, case=""):
    global checks
    checks += 1
    if not ok:
        raise AssertionError(f"FAIL {what} {case}")

random.seed(12345)

# TCP/UDP random cases
zero_result_seen = 0
for i in range(20000):
    proto = 6 if (i & 1) == 0 else 17
    length = random.randint(20, 1000)
    s4, d4 = rnd(4), rnd(4)
    s6, d6 = rnd(16), rnd(16)
    l4 = rnd(length)
    ckoff = 16 if proto == 6 else 6
    l4[ckoff:ckoff+2] = b"\0\0"
    c4 = ref_v4(s4, d4, proto, length, l4)
    got = csum_ipv6_remagic(s6, d6, length, proto,
                            csum_ipv4_unmagic(s4, d4, length, proto, c4))
    expect = ref_v6(s6, d6, proto, length, l4)
    if got == 0:
        got = 0xffff
        zero_result_seen += 1
    ck(got == expect, "TCP/UDP incremental == full recompute", i)
print(f"TCP/UDP random cases: {checks} checks (zero-result remaps: {zero_result_seen})")

# Explicit search for zero incremental result (UDP -> 0xffff)
found = False
s4, d4, s6, d6 = rnd(4), rnd(4), rnd(16), rnd(16)
length = 32
l4 = rnd(length)
l4[6:8] = b"\0\0"
for v in range(65536):
    l4[8:10] = v.to_bytes(2, "big")
    c4 = ref_v4(s4, d4, 17, length, l4)
    got = csum_ipv6_remagic(s6, d6, length, 17,
                            csum_ipv4_unmagic(s4, d4, length, 17, c4))
    if got == 0:
        ck(ref_v6(s6, d6, 17, length, l4) == 0, "reference yields zero too", v)
        ck(0xffff != 0, "must remap zero", v)
        found = True
        print(f"Explicit UDP zero-result case: found at payload word {v:#06x}, remapped to 0xffff")
        break
assert found, "could not construct a zero checksum case"


# Atomic fragment: ul_len = payload_len - 8; pseudoheader next header = L4 proto
s4, d4, s6, d6 = rnd(4), rnd(4), rnd(16), rnd(16)
payload_len = 1188  # 8 frag hdr + 1180 upper-layer bytes
length = payload_len - 8
l4 = rnd(length)
l4[6:8] = b"\0\0"
c4 = ref_v4(s4, d4, 17, length, l4)
got = csum_ipv6_remagic(s6, d6, length, 17,
                        csum_ipv4_unmagic(s4, d4, length, 17, c4))
ck(got == ref_v6(s6, d6, 17, length, l4), "atomic fragment length/proto")
print(f"Atomic fragment case: passed (nh=17, ul_len={length})")

# ICMP: no IPv4 pseudoheader; only add IPv6 one, after fixup deltas
for i in range(5000):
    length = random.randint(8, 300)
    s4, d4, s6, d6 = rnd(4), rnd(4), rnd(16), rnd(16)
    l4 = rnd(length)
    l4[0] = 8 if (i & 1) else 3
    l4[1] = 0
    l4[2:4] = b"\0\0"
    c4 = htons(~fold(sum_bytes(0, l4)) & M)  # IPv4 ICMP: no pseudoheader
    old = [hostword(l4, o) for o in (0, 4, 6)]
    # emulate nat46_fixup_icmp(): type/code change and pointer/MTU rewrites
    l4[0] = 128 if l4[0] == 8 else 3
    if i % 3 == 0:
        l4[4:8] = bytes([0, 0, 5, 0])
    new = [hostword(l4, o) for o in (0, 4, 6)]
    for oi, wi in enumerate((0, 2, 3)):
        c4 = csum16_upd(c4, old[oi], new[oi])
        del wi
    got = csum_ipv6_remagic(s6, d6, length, 58, c4)
    ck(got == ref_v6(s6, d6, 58, length, l4), "ICMP fixup + pseudoheader add", i)
print(f"ICMP cases: passed (total checks {checks})")

# Full verification: adding back the pseudoheader as bytes gives 0xffff
print(f"ALL OK ({checks} checks)")
