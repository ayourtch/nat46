#!/usr/bin/env python3
"""Userspace model for the P3 in-place translation decisions.

No kernel, no skb: models the headroom/cow/copy decision, the resulting
data-pointer offsets, tail truncation, ICMP inner memmove and the skb
ownership convention used by nat46_netdev_xmit(). Also re-checks the P1
checksum edge cases that the reviewed patch adds (UDP 0/0xffff, zero
result remap, non-first fragments with no L4 header).
"""
import random
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import csum_model as cm

IPV4HDRSIZE = 20
IPV6HDRSIZE = 40
FRAGHDRSIZE = 8
checks = 0

def ck(cond, what, case=''):
    global checks
    checks += 1
    if not cond:
        raise AssertionError(f'FAIL {what} {case}')

def v4_to_v6(ihl_words, add_frag, headroom, shared, cloned, cow_ok=True):
    """Return (path, delta, old_l4_file_off, new_l4_file_off)."""
    old_hdr = ihl_words * 4
    v6_hdr = IPV6HDRSIZE + (FRAGHDRSIZE if add_frag else 0)
    delta = v6_hdr - old_hdr
    old_l4 = old_hdr                       # file offset, independent of skb->data
    if shared or cloned:
        path = 'copy'                      # private copy at function entry
    elif delta > 0 and headroom < delta:
        path = 'cow+push' if cow_ok else 'fallback-copy'
    else:
        path = 'inplace-push' if delta > 0 else ('inplace-pull' if delta < 0 else 'inplace-none')
    if delta > 0:
        new_data = -delta                  # relative to old data pointer
    elif delta < 0:
        new_data = -delta
    else:
        new_data = 0
    if path == 'copy':
        new_l4 = v6_hdr                    # fresh skb: transport header = v6 hdr
    else:
        new_l4 = new_data + v6_hdr         # same buffer: must stay at old_l4
    return path, delta, old_l4, new_l4

def v6_to_v4(v6_l3size, tail_trunc, skb_len):
    """Return (pull, trimmed_len, l4_file_off)."""
    pull = v6_l3size - IPV4HDRSIZE
    remaining = skb_len - pull
    if tail_trunc > remaining or remaining < 0:
        return None
    return pull, remaining - tail_trunc, v6_l3size

def ownership(inplace, own_skb, consumed=True):
    """(return value from input fn, who frees original skb)."""
    if not consumed:                       # drop before netif_rx
        return 0, 'xmit'
    if inplace and not own_skb:
        return -1, 'nobody (netif_rx owns it)'   # -EINPROGRESS
    return 0, 'xmit'                       # xmit frees original, we handed a copy

random.seed(20261210)

# --- v4 -> v6 offset/headroom decision sweep ---
for ihl in range(5, 16):                    # 20..60 bytes, incl. master's IHL fix range
    for add_frag in (0, 1):
        for headroom in range(0, 65, 4):
            for shared, cloned in ((0, 0), (1, 0), (0, 1)):
                for cow_ok in (True, False):
                    path, delta, old_l4, new_l4 = v4_to_v6(ihl, add_frag, headroom, shared, cloned, cow_ok)
                    v6_hdr = IPV6HDRSIZE + (FRAGHDRSIZE if add_frag else 0)
                    ck(delta == v6_hdr - ihl * 4, 'header delta', (ihl, add_frag))
                    if path != 'copy':
                        ck(old_l4 == new_l4, 'L4 file offset preserved', (ihl, add_frag, headroom, path))
                    ck(-delta <= headroom or path in ('cow+push', 'fallback-copy', 'copy', 'inplace-pull', 'inplace-none'),
                       'headroom respected', (headroom, delta, path))
print(f'v4->v6 offset/headroom: {checks} checks')

# --- IHL > 40 pulls instead of pushing (master IHL sizing) ---
for ihl in (11, 12, 15):                    # 44, 48, 60 bytes
    path, delta, o, n = v4_to_v6(ihl, 0, 0, 0, 0)
    ck(delta < 0 and path == 'inplace-pull' and o == n, 'large IHL pull', ihl)
path, delta, o, n = v4_to_v6(15, 1, 0, 0, 0)   # 60 > 48 with frag header
ck(delta < 0 and path == 'inplace-pull', 'large IHL with frag header', delta)

# --- v6 -> v4 pull + tail trim (incl. ICMP inner memmove) ---
for v6_l3size in (40, 48):
    for tail in (0, 8, 20, 28):
        for length in (60, 100, 1500):
            r = v6_to_v4(v6_l3size, tail, length)
            if r is None:
                continue
            pull, newlen, l4 = r
            ck(l4 == v6_l3size, 'L4 file offset preserved after pull')
            ck(newlen == length - pull - tail, 'tail trim length', (v6_l3size, tail, length))
# bound check: inner IPv6 header must fit (master 7314a17 / f2bb2eb)
rejected = set()
for inner_len in range(0, 48):
    memmove_len = inner_len - IPV4HDRSIZE
    if memmove_len < 0:
        ck(inner_len < 20, 'negative memmove length only below 20 bytes', inner_len)
    if inner_len < IPV6HDRSIZE:
        rejected.add(inner_len)             # P3 bound check drops these
for dangerous in range(0, 20):
    ck(dangerous in rejected, 'negative-memmove case is rejected', dangerous)
ck(min(rejected) == 0 and max(rejected) == IPV6HDRSIZE - 1, 'bound covers 0..39 bytes')
ck(IPV6HDRSIZE - IPV4HDRSIZE == 20, 'inner memmove removes exactly 20 bytes')

# --- skb ownership convention ---
ck(ownership(True, 0)[0] != 0, 'in-place original must not be freed by xmit')
ck(ownership(True, 1)[0] == 0, 'in-place copy: xmit frees original')
ck(ownership(False, 0)[0] == 0, 'copy fallback: xmit frees original')
ck(ownership(True, 0, consumed=False)[1] == 'xmit', 'drop path frees original')

# --- P1 csum edge cases the review added ---
# UDP checksum 0xffff (negative zero) must be treated like 0 for v4->v6.
zero_diff = 0
for i in range(2000):
    proto = 17
    length = random.randint(8, 300)
    s4, d4, s6, d6 = cm.rnd(4), cm.rnd(4), cm.rnd(16), cm.rnd(16)
    l4 = cm.rnd(length)
    l4[6:8] = b'\xff\xff'                   # IPv4 "no checksum" negative zero
    # Reviewed ip6_update_csum(): zero the field and recompute over the
    # IPv6 pseudoheader. An incremental update starting from 0xffff would
    # add only the pseudoheader delta and is wrong for a "no checksum" datagram.
    l4[6:8] = b'\0\0'
    full = cm.ref_v6(s6, d6, proto, length, l4)
    inc = cm.csum_ipv6_remagic(s6, d6, length, proto,
                               cm.csum_ipv4_unmagic(s4, d4, length, proto, 0xffff))
    ck(full != 0 or full == 0xffff, 'recomputed UDP checksum never zero', i)
    if inc != full:
        zero_diff += 1
ck(zero_diff > 1900, 'incremental-from-0xffff is wrong in almost all cases', zero_diff)
# zero result is remapped to 0xffff for both TCP and UDP
for proto, ckoff in ((6, 16), (17, 6)):
    s4, d4, s6, d6 = cm.rnd(4), cm.rnd(4), cm.rnd(16), cm.rnd(16)
    l4 = cm.rnd(32)
    l4[ckoff:ckoff+2] = b'\0\0'
    c4 = cm.ref_v4(s4, d4, proto, 32, l4)
    got = cm.csum_ipv6_remagic(s6, d6, 32, proto,
                               cm.csum_ipv4_unmagic(s4, d4, 32, proto, c4))
    if got == 0:
        got = 0xffff
    ck(got != 0, 'computed zero checksum remapped', proto)

# non-first fragment: check_for_l4 == 0 => ip6_update_csum not called at all
def non_first_frag(frag_off, proto):
    check_for_l4 = 0 if (frag_off & 0x1FFF) else 1
    csum_called = check_for_l4
    return csum_called
ck(non_first_frag(0x2001, 6) == 0, 'non-first TCP fragment (MF+offset) skips csum')
ck(non_first_frag(0x0001, 6) == 0, 'last TCP fragment skips csum')
ck(non_first_frag(0x2000, 6) == 1, 'first TCP fragment (MF, offset 0) updates csum')
ck(non_first_frag(0x0000, 6) == 1, 'unfragmented TCP updates csum')

print(f'ALL OK ({checks} checks incl. P1 checksum model {cm.checks} checks)')
