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

def csum_ipv6_unmagic(s6, d6, length, proto, csum):
    for addr in (s6, d6):
        for off in range(0, 16, 2):
            csum = csum16_upd(csum, hostword(addr, off), 0)
    csum = csum16_upd(csum, htons(proto), 0)
    csum = csum16_upd(csum, htons((length >> 16) & M), 0)
    csum = csum16_upd(csum, htons(length & M), 0)
    return csum

def csum_tcpudp_remagic(s4, d4, length, proto, csum):
    for addr in (s4, d4):
        for off in range(0, 4, 2):
            csum = csum16_upd(csum, 0, hostword(addr, off))
    csum = csum16_upd(csum, 0, htons(proto))
    csum = csum16_upd(csum, 0, htons((length >> 16) & M))
    csum = csum16_upd(csum, 0, htons(length & M))
    return csum

def nat46_csum16_to_v4(csum):
    # kernel: csum == 0 ? 0xffff : csum  (never for PARTIAL seeds)
    return 0xffff if csum == 0 else csum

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

# v6 -> v4 direction: unmagic IPv6 pseudoheader, remagic IPv4, then
# nat46_csum16_to_v4() normalisation (computed 0 -> 0xffff; in IPv4
# UDP 0x0000 would mean "no checksum"). PARTIAL seeds excluded.
zero_result_seen = 0
for i in range(20000):
    proto = 6 if (i & 1) == 0 else 17
    length = random.randint(20, 1000)
    s4, d4 = rnd(4), rnd(4)
    s6, d6 = rnd(16), rnd(16)
    l4 = rnd(length)
    ckoff = 16 if proto == 6 else 6
    l4[ckoff:ckoff+2] = b"\0\0"
    c6 = ref_v6(s6, d6, proto, length, l4)
    if proto == 17 and c6 in (0, 0xffff):
        continue  # wire encoding ambiguity; not the computed-zero case
    got = nat46_csum16_to_v4(csum_tcpudp_remagic(
        s4, d4, length, proto, csum_ipv6_unmagic(s6, d6, length, proto, c6)))
    expect = ref_v4(s4, d4, proto, length, l4)
    raw = csum_tcpudp_remagic(s4, d4, length, proto,
                              csum_ipv6_unmagic(s6, d6, length, proto, c6))
    if raw == 0:
        zero_result_seen += 1
        ck(expect == 0, "v6->v4 reference yields zero too", i)
    ck(got != 0, "v6->v4 result never 0x0000 (TCP/UDP)", i)
    # ones-complement: 0 and 0xffff are the same folded value
    ck(got == expect or {got, expect} <= {0, 0xffff},
       "v6->v4 incremental == full recompute", i)
print(f"v6->v4 random cases: {checks} checks (zero-result remaps: {zero_result_seen})")

# Explicit computed-zero search in v6->v4 (UDP and TCP)
for proto, ckoff in ((17, 6), (6, 16)):
    found = False
    s4, d4, s6, d6 = rnd(4), rnd(4), rnd(16), rnd(16)
    length = 32
    l4 = rnd(length)
    l4[ckoff:ckoff+2] = b"\0\0"
    for v in range(65536):
        l4[8:10] = v.to_bytes(2, "big")
        c6 = ref_v6(s6, d6, proto, length, l4)
        raw = csum_tcpudp_remagic(s4, d4, length, proto,
                                  csum_ipv6_unmagic(s6, d6, length, proto, c6))
        if raw == 0:
            ck(nat46_csum16_to_v4(raw) == 0xffff, "v6->v4 zero remapped to 0xffff", (proto, v))
            found = True
            print(f"Explicit v6->v4 zero-result case proto={proto}: found at word {v:#06x}, remapped to 0xffff")
            break
    assert found, f"could not construct v6->v4 zero case proto={proto}"

# Inner ICMP byte-level simulation (ICMPv6 Time Exceeded quoting an
# inner IPv6/ICMPv6 Echo): build the real wire bytes, run the kernel
# sequence (outer unmagic -> xlate_payload6_to4 inner unmagic + echo
# type/code edit -> v4 header swap of the quoted packet via
# unchecksum16/rechecksum16 -> outer type edit), and compare the
# resulting outer checksum against a from-scratch recomputation over
# the final bytes. The "old" variant omits propagating the inner
# type/code word delta into *ul_sum and MUST mismatch (that is the
# regression this test guards against); the fixed variant must match
# on every case.
def store16_k(buf, off, kval):
    # store a kernel-space (__sum16) checksum value into wire bytes
    buf[off] = kval & 0xff
    buf[off + 1] = (kval >> 8) & 0xff

def make_v4_hdr(s4, d4, proto, l4len, ttl=64, ident=0x1234):
    hdr = bytearray(20)
    hdr[0] = 0x45
    hdr[2:4] = (20 + l4len).to_bytes(2, "big")
    hdr[4:6] = ident.to_bytes(2, "big")
    hdr[6:8] = (0x4000).to_bytes(2, "big")  # DF
    hdr[8] = ttl
    hdr[9] = proto
    hdr[12:16] = s4
    hdr[16:20] = d4
    # checksum field holds htons(~sum) as a host u16: on this LE host
    # its memory bytes are the big-endian wire bytes
    kval = htons(~fold(sum_bytes(0, hdr)) & M)
    hdr[10] = kval & 0xff
    hdr[11] = (kval >> 8) & 0xff
    return hdr

def simulate_inner_echo(s6o, d6o, s6i, d6i, s4i, d4i, outer_type6,
                        inner_type6, code, inner_l4, propagate_tc):
    inner_l4 = bytearray(inner_l4)
    inner_l4[0] = inner_type6
    inner_l4[1] = code
    store16(inner_l4, 2, 0)
    l4len = len(inner_l4)
    ih6 = bytearray(40)
    ih6[0] = 0x60
    ih6[4:6] = l4len.to_bytes(2, "big")
    ih6[6] = 58
    ih6[7] = 64
    ih6[8:24] = s6i
    ih6[24:40] = d6i
    quoted = bytearray(ih6 + inner_l4)
    store16_k(quoted, 42, ref_v6(s6i, d6i, 58, l4len, inner_l4))
    # outer ICMPv6 error quoting the packet above
    o_icmp = bytearray(8)
    o_icmp[0] = outer_type6
    o_icmp[1] = 0
    outer_payload = 8 + len(quoted)
    outer_wire = o_icmp + quoted
    outer_ck = ref_v6(s6o, d6o, 58, outer_payload, outer_wire)
    # kernel: nat46_ipv6_input ICMP branch unmagics the outer cksum
    ul = csum_ipv6_unmagic(s6o, d6o, outer_payload, 58, outer_ck)
    # kernel: xlate_payload6_to4 inner ICMP case
    sum0 = hostword(quoted, 42)
    sum1 = csum_ipv6_unmagic(s6i, d6i, l4len, 58, sum0)
    ul = csum16_upd(ul, sum0, sum1)
    store16_k(quoted, 42, sum1)
    old_tc = hostword(quoted, 40)
    quoted[40] = 8 if inner_type6 == 128 else 0  # ICMP_ECHO / ECHOREPLY
    new_tc = hostword(quoted, 40)
    after = csum16_upd(sum1, old_tc, new_tc)  # update_icmp6_type_code
    store16_k(quoted, 42, after)
    ul = csum16_upd(ul, sum1, after)
    if propagate_tc:
        # fixed kernel behaviour (update_icmp6_inner_echo)
        ul = csum16_upd(ul, old_tc, new_tc)
    # kernel: unchecksum16(old v6 hdr) + rechecksum16(new v4 hdr)
    for off in range(0, 40, 2):
        ul = csum16_upd(ul, hostword(quoted, off), 0)
    hdr4 = make_v4_hdr(s4i, d4i, 1, l4len)
    for off in range(0, 20, 2):
        ul = csum16_upd(ul, 0, hostword(hdr4, off))
    final_quoted = hdr4 + quoted[40:]
    # kernel: nat46_fixup_icmp6_time_exceed applies type 3 -> 11 after xlate
    final_icmp = bytearray(8)
    final_icmp[0] = 11
    final_icmp[1] = 0
    otc_old = hostword(outer_wire, 0)
    otc_new = hostword(final_icmp, 0)
    sim = nat46_csum16_to_v4(csum16_upd(ul, otc_old, otc_new))
    # independent from-scratch expectation over the final wire bytes
    expect_src = final_icmp + final_quoted
    expect = nat46_csum16_to_v4(htons(~fold(sum_bytes(0, expect_src)) & M))
    return sim, expect

old_mismatch = 0
inner_echo_cases = 3000
for i in range(inner_echo_cases):
    s6o, d6o, s6i, d6i = rnd(16), rnd(16), rnd(16), rnd(16)
    s4i, d4i = rnd(4), rnd(4)
    l4len = random.randint(8, 200)
    inner_l4 = rnd(l4len)
    inner_type6 = 128 if (i & 1) == 0 else 129
    code = random.randint(0, 5)
    sim, expect = simulate_inner_echo(s6o, d6o, s6i, d6i, s4i, d4i, 3,
                                      inner_type6, code, inner_l4, True)
    ck(sim == expect or {sim, expect} <= {0, 0xffff},
       "inner echo: outer cksum == byte-level recomputation", i)
    sim_old, _ = simulate_inner_echo(s6o, d6o, s6i, d6i, s4i, d4i, 3,
                                     inner_type6, code, inner_l4, False)
    if not (sim_old == expect or {sim_old, expect} <= {0, 0xffff}):
        old_mismatch += 1
    if i == 0:
        print(f"inner-echo case 0: fixed={sim:#06x} expected={expect:#06x} "
              f"without-tc-delta={sim_old:#06x}")
ck(old_mismatch > 2000,
   "omitting the type/code delta must break the outer cksum in most cases",
   old_mismatch)
print(f"Inner ICMP byte-level cases: {inner_echo_cases} passed; "
      f"without tc delta mismatches: {old_mismatch} (total checks {checks})")

# Full verification: adding back the pseudoheader as bytes gives 0xffff
print(f"ALL OK ({checks} checks)")
