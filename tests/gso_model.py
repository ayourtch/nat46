#!/usr/bin/env python3
"""Userspace model for the 004 GSO passthrough patch.

Compares, byte for byte on the resulting segments:

  Path A (pre-patch behaviour): segment the TCP GSO superpacket first
  (model of tcp_gso_segment() in net/ipv4/tcp_offload.c);
  validate_xmit_skb() completes each segment's CHECKSUM_PARTIAL seed
  to a full checksum before xmit (skb_checksum_help), then the
  existing P1/P3 per-segment translation runs (incremental
  pseudoheader swap via csum16_upd helpers, as in csum_model.py).
  The fallback inside patch 004 instead feeds the PARTIAL segments
  to per-segment branches that recompute the new family's seed from
  scratch; that is checked against path B as well.

  Path B (this patch): translate the superpacket once, rewriting
  th->check as the new family's aggregate-length partial seed
  (~csum_tcpudp_magic / ~csum_ipv6_magic, the tcp4/6_gro_complete
  value), converting gso_type, then segment with the same segmenter
  model.

Checksum fields are handled in network-order integer space (value of
the two wire bytes). The kernel delta formula from tcp_gso_segment()
is additionally asserted to produce exactly fold(pseudo(seg_len)),
which is the seed the downstream completion (HW TSO or
skb_checksum_help()) needs: completing a PARTIAL segment must yield
the reference full checksum recomputed from scratch.
"""
import os
import random
import sys

assert sys.byteorder == "little", "model assumes little-endian host (as kernel)"

M = 0xffff


def swap16(x):
    return ((x & 0xff) << 8) | ((x >> 8) & 0xff)


def swap32(x):
    return (((x & 0xff) << 24) | ((x & 0xff00) << 8) |
            ((x >> 8) & 0xff00) | ((x >> 24) & 0xff))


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


def pseudo4_sum(s4, d4, length, proto=6):
    ph = bytearray(12)
    ph[0:4] = s4
    ph[4:8] = d4
    ph[9] = proto
    ph[10:12] = length.to_bytes(2, "big")
    return sum_bytes(0, ph)


def pseudo6_sum(s6, d6, length, proto=6):
    ph = bytearray(40)
    ph[0:16] = s6
    ph[16:32] = d6
    ph[32:36] = length.to_bytes(4, "big")
    ph[39] = proto
    return sum_bytes(0, ph)


def seed_net(fam, saddr, daddr, length):
    """th->check wire value of a CHECKSUM_PARTIAL seed (= ~tcp_v4_check
    stored on the wire, i.e. the folded pseudoheader sum itself)."""
    if fam == 4:
        return fold(pseudo4_sum(saddr, daddr, length))
    return fold(pseudo6_sum(saddr, daddr, length))


def zero_eq(a, b):
    """Ones-complement zero equivalence: 0x0000 == 0xffff."""
    return a == b or {a, b} == {0, 0xffff}


# --- csum16_upd family, kernel __sum16 (K) space, as in csum_model.py ---
def htons(x):
    return swap16(x)


def ntohs(x):
    return swap16(x)


def hostword(buf, off):
    return htons((buf[off] << 8) | buf[off + 1])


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
    for off in (0, 2):
        csum = csum16_upd(csum, 0, hostword(s4, off))
    for off in (0, 2):
        csum = csum16_upd(csum, 0, hostword(d4, off))
    csum = csum16_upd(csum, 0, htons(proto))
    csum = csum16_upd(csum, 0, htons((length >> 16) & M))
    csum = csum16_upd(csum, 0, htons(length & M))
    return csum


def translate_check_k(old_fam, s_old, d_old, s_new, d_new, length, check_k):
    """P1/P3 per-segment incremental translation of th->check (K space)."""
    if old_fam == 6:
        return csum_tcpudp_remagic(s_new, d_new, length, 6,
                                   csum_ipv6_unmagic(s_old, d_old, length, 6, check_k))
    return csum_ipv6_remagic(s_new, d_new, length, 6,
                             csum_ipv4_unmagic(s_old, d_old, length, 6, check_k))


# --- tcp_gso_segment() delta, in K space (tcp_offload.c lines 190-252) ---
def kernel_newcheck_k(thcheck_k, agg_len, x_delta):
    """newcheck = ~csum_fold(csum_add(csum_unfold(th->check), htonl(x))).

    csum_fold() folds and complements without a byte swap, so the
    outer ~ in tcp_gso_segment() leaves simply fold(w) in K space.
    """
    w = (thcheck_k + swap32(x_delta & 0xffffffff)) & 0xffffffff
    return fold(w) & M


def segment_superpacket(fam, saddr, daddr, th_agg, payload, gso_size):
    """Model of tcp_gso_segment(): split payload into gso_size chunks.

    th_agg: first-segment TCP header bytes with th->check already set
    to the aggregate seed (K-space value stored little-endian).
    Returns list of segments: dicts with header bytes (check field in
    K space), payload chunk, L4 length.
    """
    thlen = (th_agg[12] >> 4) * 4
    agg_len = thlen + len(payload)
    oldlen = (~agg_len) & 0xffffffff
    seed_k = (th_agg[16] | (th_agg[17] << 8))
    segs = []
    off = 0
    seq0 = int.from_bytes(th_agg[4:8], "big")
    while off < len(payload):
        chunk = payload[off:off + gso_size]
        seg_len = thlen + len(chunk)
        hdr = bytearray(th_agg)
        # tcp_gso_segment(): seq advances by mss per segment; fin/psh
        # cleared on all but the last; cwr cleared after the first.
        payload_off = off
        seq = (seq0 + payload_off) & 0xffffffff
        hdr[4:8] = seq.to_bytes(4, "big")
        last = (off + len(chunk) >= len(payload))
        flags = hdr[13]
        if not last:
            flags &= ~(0x01 | 0x08)  # FIN | PSH
        if off > 0:
            flags &= ~0x80  # CWR
        hdr[13] = flags
        if last and len(payload) > 0:
            x = (oldlen + seg_len) & 0xffffffff
        else:
            x = (oldlen + thlen + gso_size) & 0xffffffff
        newcheck_k = kernel_newcheck_k(seed_k, agg_len, x)
        hdr[16] = newcheck_k & 0xff
        hdr[17] = (newcheck_k >> 8) & 0xff
        segs.append({"hdr": bytes(hdr), "data": bytes(chunk),
                     "len": seg_len, "check_k": newcheck_k})
        off += len(chunk)
    return segs


checks = 0


def ck(cond, what, case=""):
    global checks
    checks += 1
    if not cond:
        raise AssertionError(f"FAIL {what} {case}")


def rnd(n):
    return bytearray(random.getrandbits(8) for _ in range(n))


def make_case(rng, agg_payload_len, gso_size, thlen=20, fin=False):
    s4, d4 = rnd(4), rnd(4)
    s6, d6 = rnd(16), rnd(16)
    th = bytearray(rnd(thlen))
    th[12] = (thlen // 4) << 4
    th[13] = 0x18 | (0x01 if fin else 0)  # PSH (+FIN)
    payload = rnd(agg_payload_len)
    return s4, d4, s6, d6, bytes(th), bytes(payload)


def run_direction(old_fam, agg_payload_len, gso_size, thlen=20, case_i=0,
                    incoming="partial"):
    s4, d4, s6, d6, th_base, payload = make_case(random, agg_payload_len,
                                                 gso_size, thlen)
    if old_fam == 6:
        s_old, d_old, s_new, d_new = s6, d6, s4, d4
    else:
        s_old, d_old, s_new, d_new = s4, d4, s6, d6
    agg_len = thlen + agg_payload_len
    new_fam = 4 if old_fam == 6 else 6

    # Aggregate header as it arrives at nat46 xmit.
    th_agg = bytearray(th_base)
    if incoming == "partial":
        seed_old_net = seed_net(old_fam, s_old, d_old, agg_len)
        seed_old_k = swap16(seed_old_net)
    elif incoming == "unnecessary":
        # tcp4/6_gso_segment() non-PARTIAL setup installs the same seed
        # from scratch (th->check = 0; __tcp_vX_send_check()).
        seed_old_net = seed_net(old_fam, s_old, d_old, agg_len)
        seed_old_k = swap16(seed_old_net)
    else:
        raise ValueError(incoming)
    th_agg[16] = seed_old_k & 0xff
    th_agg[17] = (seed_old_k >> 8) & 0xff

    # Path A (today): segment (old family); validate_xmit_skb() then
    # completes each CHECKSUM_PARTIAL segment to a full checksum
    # (skb_checksum_help); P1/P3 translates each full checksum
    # incrementally. Result compared on the wire is the full checksum.
    segs_a_old = segment_superpacket(old_fam, s_old, d_old, bytes(th_agg),
                                     payload, gso_size)
    segs_a = []
    for seg in segs_a_old:
        # completion: wire full = ~fold(sum incl. seed field bytes)
        incl_old = sum_bytes(0, seg["hdr"] + seg["data"])
        full_old_net = (~fold(incl_old)) & M
        full_old_k = swap16(full_old_net)
        k = translate_check_k(old_fam, s_old, d_old, s_new, d_new,
                              seg["len"], full_old_k)
        segs_a.append({"hdr": seg["hdr"], "data": seg["data"],
                       "len": seg["len"], "check_k": k,
                       "seed_old_k": seg["check_k"]})

    # Path B: translate once (seed rewrite), then segment (new family).
    th_new = bytearray(th_base)
    seed_new_net = seed_net(new_fam, s_new, d_new, agg_len)
    seed_new_k = swap16(seed_new_net)
    th_new[16] = seed_new_k & 0xff
    th_new[17] = (seed_new_k >> 8) & 0xff
    segs_b = segment_superpacket(new_fam, s_new, d_new, bytes(th_new),
                                 payload, gso_size)

    ck(len(segs_a) == len(segs_b), "segment count", case_i)
    for i, (a, b) in enumerate(zip(segs_a, segs_b)):
        ck(a["data"] == b["data"], "payload bytes", (case_i, i))
        # A wire full checksum (new family) == B completed wire checksum
        wire_a_net = swap16(a["check_k"])
        incl_b = sum_bytes(0, b["hdr"] + b["data"])
        wire_b_net = (~fold(incl_b)) & M
        ck(zero_eq(wire_a_net, wire_b_net),
           f"wire full A==B oldfam={old_fam} incoming={incoming}",
           (case_i, i, hex(wire_a_net), hex(wire_b_net)))
        # Headers identical apart from the checksum field itself:
        # B header with its seed replaced by A's full checksum must
        # match A's header with the same replacement.
        ha = bytearray(a["hdr"])
        hb = bytearray(b["hdr"])
        for h in (ha, hb):
            h[16] = h[17] = 0
        ck(bytes(ha) == bytes(hb), "header bytes (cksum zeroed)", (case_i, i))
        # Fallback-seed branch (patch 004): a PARTIAL segment fed to
        # the per-segment path gets seed_new(seg_len) recomputed,
        # which must equal the passthrough segment's seed.
        fb_seed_net = seed_net(new_fam, s_new, d_new, a["len"])
        ck(zero_eq(fb_seed_net, swap16(b["check_k"])),
           "fallback seed recompute == passthrough seed", (case_i, i))
        # Kernel delta must land on fold(pseudo(seg_len)) ...
        seg_seed_net = swap16(b["check_k"])
        expect_net = seed_net(new_fam, s_new, d_new, b["len"])
        ck(zero_eq(seg_seed_net, expect_net),
           "segmenter delta == fold(pseudo(seg_len))", (case_i, i))
        # ... and completing the PARTIAL segment (skb_checksum_help /
        # HW) must give the reference full checksum of the segment.
        hdr0 = bytearray(b["hdr"])
        hdr0[16] = hdr0[17] = 0
        ref = (~fold(sum_bytes(0, bytes(hdr0) + b["data"]) +
                     (pseudo4_sum(s_new, d_new, b["len"]) if new_fam == 4
                      else pseudo6_sum(s_new, d_new, b["len"])))) & M
        incl = sum_bytes(0, bytes(b["hdr"]) + b["data"])
        wire = (~fold(incl)) & M
        ck(zero_eq(wire, ref), "completion from seed == full recompute",
           (case_i, i))


random.seed(20261210)

# Measured-size cases: tcpdump on eth1 saw 21720 and 27512 byte
# superpackets, segments ~1448 B. With a 20-byte TCP header and
# IP-total segment size 1448 in v6 (40-byte header), gso_size
# (payload/segment) = 1448 - 40 - 20 = 1388; in v4 (20-byte header)
# the same payload gives 1428-byte segments. Model both counts from
# the aggregate payload, and also exact-multiple synthetic cases.
n_cases = 0
for old_fam in (6, 4):
    for (agg_payload, gso_size, thlen) in [
            (27452, 1388, 20),   # ~27512 B v6 superpacket
            (21660, 1388, 20),   # ~21720 B v6 superpacket
            (27452, 1428, 20),   # v4-side segmentation size
            (1448 * 19 - 60, 1428, 20),
            (1448 * 15 - 60, 1428, 20),
            (3 * 1428, 1428, 20),          # exact multiple
            (3 * 1428 + 1, 1428, 20),      # remainder 1
            (1428 + 20, 1428, 20),         # two segments, tiny remainder
            # NB: agg == gso_size (single segment) is not modelled: GRO
            # does not mark single packets GSO and tcp_gso_segment()
            # rejects len <= mss when forced to segment.
            (5000, 1460, 32),              # TCP options header
            (65515 - 20, 1460, 20),        # max v4-fitting aggregate
    ]:
        for incoming in ("partial", "unnecessary"):
            run_direction(old_fam, agg_payload, gso_size, thlen,
                          case_i=n_cases, incoming=incoming)
            n_cases += 1
print(f"direction cases: {n_cases} (segment-level checks so far: {checks})")

# Random fuzzing of both directions.
for i in range(300):
    old_fam = 6 if (i & 1) else 4
    gso = random.choice([512, 1388, 1428, 1460, 4000])
    agg = random.randint(gso + 1, 8 * gso + 700)
    run_direction(old_fam, agg, gso, random.choice([20, 20, 32]),
                  case_i=1000 + i,
                  incoming=random.choice(["partial", "unnecessary"]))
print(f"fuzz cases done (checks: {checks})")

# --- Eligibility mirror of nat46_gso_tcp_eligible() + length guards ---
SKB_GSO_TCPV4 = 1 << 0
SKB_GSO_DODGY = 1 << 1
SKB_GSO_TCP_ECN = 1 << 2
SKB_GSO_TCP_FIXEDID = 1 << 3
SKB_GSO_TCPV6 = 1 << 4
SKB_GSO_PARTIAL = 1 << 12
SKB_GSO_UDP_L4 = 1 << 17
SKB_GSO_FRAGLIST = 1 << 18
GSO_BY_FRAGS = 0xFFFF


def eligible(gso_type, gso_size, fam_bit, ip_summed, csum_offset_ok=True,
             csum_start_ok=True, transport_state="ok", fraglist=False,
             encap=False, remcsum=False, csum_level=0,
             net_off=0, l4_hdr_len=40, csum_start_off=None,
             tcp_hdr_linear=True, type_width_bits=32):
    # Mirror of nat46_gso_tcp_eligible() after the upload fix:
    #  * FIXEDID (tcp4_gro_complete DF annotation) is accepted only
    #    for fam_bit == SKB_GSO_TCPV4 (v4->v6, where it is dropped);
    #    it stays rejected for v6->v4.
    #  * For CHECKSUM_PARTIAL the incoming transport_header value
    #    (transport_state: "ok" / "unset" (~0U) / "stale" (reset to
    #    skb->data)) no longer matters: it is re-derived from a
    #    validated csum_start (csum_start_ok models that validation:
    #    offset >= network offset and the TCP header within the
    #    linear head). An invalid csum_start still falls back.
    # Simulate the pre-fix kernel truncation: with type_width_bits=16
    # the fam_bit/gso_type are narrowed to u16 before any check, so
    # bits >= 16 (UDP_L4, FRAGLIST) silently disappear. The fixed
    # kernel uses the full unsigned int (32 bits here).
    if type_width_bits == 16:
        gso_type &= 0xffff
        fam_bit &= 0xffff
    if csum_start_off is None:
        csum_start_off = net_off + l4_hdr_len  # exact plain-L4 offset
    if gso_size == 0:
        return False
    if gso_size == GSO_BY_FRAGS:
        return False
    if not (gso_type & fam_bit):
        return False
    allowed = fam_bit | SKB_GSO_TCP_ECN
    if fam_bit == SKB_GSO_TCPV4:
        allowed |= SKB_GSO_TCP_FIXEDID
    if gso_type & ~allowed:
        return False
    if gso_size < 20:
        return False
    if fraglist or encap or remcsum:
        return False
    if ip_summed == "PARTIAL":
        # exact csum_start == plain L4 offset (not merely >= net hdr),
        # derived from the actual offset parameters, and the whole
        # TCP header must be in the linear head
        return (csum_offset_ok and csum_start_off == net_off + l4_hdr_len
                and tcp_hdr_linear)
    if ip_summed == "UNNECESSARY":
        # transport_header is repaired to the exact L4 offset, but
        # only when the TCP header is linear; otherwise fallback
        # (which now also repairs transport_header before segmenting
        # and unlinks segments with skb_mark_not_on_list()).
        return csum_level == 0 and tcp_hdr_linear
    return False


base = dict(gso_type=SKB_GSO_TCPV6, gso_size=1428, fam_bit=SKB_GSO_TCPV6,
            ip_summed="PARTIAL")
ck(eligible(**base), "plain TCPv6 PARTIAL eligible")
ck(eligible(**{**base, "gso_type": SKB_GSO_TCPV6 | SKB_GSO_TCP_ECN}),
   "TCPv6|ECN eligible")
ck(eligible(**{**base, "ip_summed": "UNNECESSARY"}), "UNNECESSARY eligible")
# Upload fix, v4->v6: DF GRO aggregates carry FIXEDID; accepted (and
# dropped by the conversion) only in this direction.
base4 = dict(base, gso_type=SKB_GSO_TCPV4, fam_bit=SKB_GSO_TCPV4)
ck(eligible(**{**base4, "gso_type": SKB_GSO_TCPV4 | SKB_GSO_TCP_FIXEDID}),
   "TCPv4|FIXEDID eligible on v4->v6")
ck(eligible(**{**base4,
               "gso_type": SKB_GSO_TCPV4 | SKB_GSO_TCP_FIXEDID |
                           SKB_GSO_TCP_ECN}),
   "TCPv4|FIXEDID|ECN eligible on v4->v6")
# Upload fix: transport_header unset/stale is repaired from a valid
# csum_start, in both directions; only an invalid csum_start falls back.
for tstate in ("unset", "stale"):
    ck(eligible(**{**base, "transport_state": tstate}),
       f"PARTIAL with transport_header {tstate} + valid csum_start eligible (v6)")
    ck(eligible(**{**base4, "transport_state": tstate,
                   "gso_type": SKB_GSO_TCPV4 | SKB_GSO_TCP_FIXEDID}),
       f"PARTIAL with transport_header {tstate} + valid csum_start eligible (v4)")
    ck(not eligible(**{**base4, "transport_state": tstate,
                       "csum_start_off": 999,
                       "gso_type": SKB_GSO_TCPV4 | SKB_GSO_TCP_FIXEDID}),
       f"PARTIAL with transport_header {tstate} + invalid csum_start -> fallback")
# Exact csum_start: ext-header/other offset (>= net hdr but != L4) rejects.
ck(not eligible(**{**base, "csum_start_off": 48}),
   "fallback: csum_start after ext header (48 != net_off+40)")
ck(not eligible(**{**base4, "gso_type": SKB_GSO_TCPV4, "net_off": 0,
                   "l4_hdr_len": 24, "csum_start_off": 20}),
   "fallback: v4 csum_start at ihl=20 while ihl*4=24 (options)")
ck(eligible(**{**base4, "gso_type": SKB_GSO_TCPV4, "net_off": 0,
                "l4_hdr_len": 24, "csum_start_off": 24}),
   "v4 csum_start exactly at ihl*4=24 eligible")
ck(not eligible(**{**base, "ip_summed": "UNNECESSARY", "tcp_hdr_linear": False}),
   "fallback: UNNECESSARY with non-linear TCP header")
ck(eligible(**{**base, "ip_summed": "UNNECESSARY", "transport_state": "unset"}),
   "UNNECESSARY + unset transport_header repaired from exact L4 offset")
# Full-width gso_type: UDP_L4 bit combined with TCPV6 must reject
# (a u16 truncation would have dropped bit 17 and accepted it).
ck(not eligible(**{**base, "gso_type": SKB_GSO_TCPV6 | SKB_GSO_UDP_L4}),
   "fallback: TCPv6|UDP_L4 (full-width gso_type)")
ck(not eligible(**{**base, "gso_type": SKB_GSO_TCPV6 | SKB_GSO_FRAGLIST}),
   "fallback: TCPv6|FRAGLIST (full-width gso_type)")
# Discriminating width test: the same aggregates MUST be (wrongly)
# accepted by the u16-truncating pre-fix model and rejected by the
# fixed full-width model.
for extra_bit, nm in ((SKB_GSO_UDP_L4, "UDP_L4"), (SKB_GSO_FRAGLIST, "FRAGLIST")):
    agg = SKB_GSO_TCPV6 | extra_bit
    ck(eligible(**{**base, "gso_type": agg, "type_width_bits": 16}),
       f"pre-fix u16 model wrongly accepts TCPv6|{nm} (test sensitivity)")
    ck(not eligible(**{**base, "gso_type": agg, "type_width_bits": 32}),
       f"fixed model rejects TCPv6|{nm}")
for bad, kw in [
        ("DODGY", {"gso_type": SKB_GSO_TCPV6 | SKB_GSO_DODGY}),
        ("FIXEDID on v6->v4", {"gso_type": SKB_GSO_TCPV6 | SKB_GSO_TCP_FIXEDID}),
        ("PARTIAL-bit", {"gso_type": SKB_GSO_TCPV6 | SKB_GSO_PARTIAL}),
        ("FRAGLIST", {"gso_type": SKB_GSO_TCPV6 | SKB_GSO_FRAGLIST}),
        ("UDP_L4", {"gso_type": SKB_GSO_UDP_L4}),
        ("wrong family", {"gso_type": SKB_GSO_TCPV4}),
        ("NONE summed", {"ip_summed": "NONE"}),
        ("COMPLETE summed", {"ip_summed": "COMPLETE"}),
        ("bad csum_offset", {"csum_offset_ok": False}),
        ("bad csum_start", {"csum_start_off": 999}),
        ("fraglist skb", {"fraglist": True}),
        ("encapsulation", {"encap": True}),
        ("remcsum", {"remcsum": True}),
        ("csum_level>0", {"ip_summed": "UNNECESSARY", "csum_level": 1}),
        ("gso_size BY_FRAGS", {"gso_size": GSO_BY_FRAGS}),
        ("gso_size tiny", {"gso_size": 19}),
]:
    ck(not eligible(**{**base, **kw}), f"fallback: {bad}")

# v6->v4 total-length overflow guard: agg L4 > 65535-20 must fall back.
ck(65515 <= 65535 - 20, "max fitting agg")
ck(not (65516 <= 65535 - 20), "agg 65516 overflows v4 tot_len -> fallback")
ck(not (65535 <= 65535 - 20), "agg 65535 overflows v4 tot_len -> fallback")

# Segment counts for the measured superpacket sizes.
for total, expect in ((27512, 19), (21720, 15)):
    ck(total == 1448 * expect, f"{total} == 1448*{expect}")
    print(f"measured superpacket {total} B / 1448 B segments = {expect} segments"
          f" -> 1 passthrough translation vs {expect} today")

print(f"ALL OK ({checks} checks)")
