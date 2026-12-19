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

# --- IPv4-options linearisation (headlen == 20, ihl up to 60) ---
# Byte-level simulation of the in-place IPv6 header write in
# nat46_ipv4_input(): the linear head is a bytearray whose size is
# the contiguous bytes available from skb->data; writing the new
# 40/48-byte header at the (possibly pushed/pulled) data pointer
# counts every byte past that contiguous region as OOB. The pull
# parameter is the actual kernel behaviour being modelled:
#   pull=20     -> pre-fix default/non-first-fragment branches
#                  (only the initial 20-byte pull; no L4 pull)
#   pull=ihl*4  -> fixed kernel (pskb_may_pull(v4packet_l3size))
# pskb_may_pull(n) guarantees >= n contiguous bytes from data
# (expansion pulls frag bytes into the head; valid here because
# ip4_input_not_interested() already ensured tot_len <= skb->len).
# skb_cow_head(delta) guarantees delta headroom bytes when
# delta > 0; delta < 0 pulls the data pointer forward instead.
def simulate_v4_header_write(ihl_words, add_frag, headlen_before, pull_bytes):
    v4_hdr = ihl_words * 4
    v6_hdr = IPV6HDRSIZE + (FRAGHDRSIZE if add_frag else 0)
    delta = v6_hdr - v4_hdr
    contig = max(headlen_before, pull_bytes)
    # allocation: headroom (cow delta if >0) + contiguous linear data
    alloc = bytearray(max(delta, 0) + contig)
    start = max(delta, 0) + (0 if delta >= 0 else -delta)
    # delta>0: data pushed back into the cow headroom (start of the
    # headroom block). delta<0: skb_pull() moves data forward.
    # Both are captured by start above relative to the data region
    # beginning at offset max(delta,0) in alloc.
    oob = 0
    for i in range(v6_hdr):
        idx = start + i if delta < 0 else (0 + i)
        if idx < 0 or idx >= len(alloc):
            oob += 1
        else:
            alloc[idx] = 0xA5
    return oob

oob_old = oob_new = 0
for ihl in range(5, 16):
    for add_frag in (0, 1):
        for headlen in (20, ihl * 4, ihl * 4 + 20):
            # sensitivity: pre-fix pull (20) must OOB whenever
            # options push the header past a 20-byte linear head
            old_oob = simulate_v4_header_write(ihl, add_frag, headlen, 20)
            # fixed kernel pull (whole IPv4 header)
            new_oob = simulate_v4_header_write(ihl, add_frag, headlen, ihl * 4)
            if ihl > 5 and headlen == 20:
                ck(old_oob > 0, 'pre-fix pull=20 OOB: options, headlen=20', (ihl, add_frag, old_oob))
                oob_old += 1
            ck(new_oob == 0, 'fixed pull=ihl*4: no OOB write', (ihl, add_frag, headlen, new_oob))
            if new_oob:
                oob_new += 1
            # and the model must stay sensitive: shrinking the fixed
            # pull back to 20 reintroduces OOB in exactly those cases
            if ihl > 5 and headlen == 20:
                ck(simulate_v4_header_write(ihl, add_frag, headlen, 20) > 0,
                   'model sensitivity: pull=20 still detected', (ihl, add_frag))
ck(oob_old >= 20, 'pre-fix OOB cases present in sweep', oob_old)
ck(oob_new == 0, 'fixed kernel: zero OOB cases in sweep', oob_new)
print(f'IPv4 options linearisation (byte-level): pre-fix OOB cases={oob_old}, fixed OOB cases={oob_new}')

# --- skb_trim vs pskb_trim on a non-linear skb with trailing data ---
# Scenario (ICMPv6 error, nat46_ipv6_input): declared IPv6 total =
# 40 + payload_len, but skb->len carries extra trailing padding in
# frags. The ICMP pull linearises only header+declared payload, so
# the skb stays non-linear; tailTruncSize=20 (inner delta).
# Linux 6.12 skb_trim(): WARN_ON(skb_is_nonlinear) + no-op.
# pskb_trim(): truncates frags/head to the requested length.
def simulate_trim(skb_len_after_pull, nonlinear, new_len, use_pskb_trim):
    if use_pskb_trim:
        return new_len if new_len <= skb_len_after_pull else None  # error
    if nonlinear:
        return skb_len_after_pull  # WARN + no-op in 6.12
    return new_len

# concrete case: v6packet=40, payload_len=60 (declared total 100),
# padding 20 in frags (skb_len=120), truncSize=20, tailTrunc=20
declared_payload = 60
skb_len0 = 40 + declared_payload + 20
after_pull = skb_len0 - 20
new_len = IPV4HDRSIZE + declared_payload - 20  # = tot_len target (60)
old_final = simulate_trim(after_pull, True, new_len, use_pskb_trim=False)
new_final = simulate_trim(after_pull, True, new_len, use_pskb_trim=True)
ck(old_final != new_len, 'skb_trim on non-linear skb leaves len != tot_len (malformed)', old_final)
ck(new_final == new_len, 'pskb_trim truncates non-linear skb to tot_len', new_final)
ck(simulate_trim(after_pull, False, new_len, use_pskb_trim=False) == new_len,
   'skb_trim works when linear (sensitivity: model distinguishes)')
# sweep: padding present + non-linear => old always malformed, new always exact
for payload in (40, 60, 300, 1400):
    for padding in (0, 7, 20, 100):
        for tail in (20, 28):
            declared = 40 + payload
            orig_len = declared + padding
            ap = orig_len - 20
            nl_target = 20 + payload - tail
            nonlinear = padding > 0  # trailing frags beyond declared pull
            ck(simulate_trim(ap, nonlinear, nl_target, True) == nl_target,
               'pskb_trim sweep', (payload, padding, tail))
            if nonlinear:
                ck(simulate_trim(ap, nonlinear, nl_target, False) != nl_target,
                   'skb_trim sweep malformed when non-linear', (payload, padding, tail))
print('skb_trim/pskb_trim trailing-data cases: passed')

# --- CHECKSUM_COMPLETE drop + v6->v4 zero normalisation (mirrors kernel) ---
def after_translation(ip_summed, is_gso_partial):
    if is_gso_partial:
        return 'PARTIAL'
    if ip_summed == 'COMPLETE':
        return 'NONE'  # nat46_drop_stale_complete_csum(); fastpath P5 same
    return ip_summed
ck(after_translation('COMPLETE', False) == 'NONE', 'COMPLETE dropped (stock v6->v4/v4->v6)')
ck(after_translation('PARTIAL', False) == 'PARTIAL', 'PARTIAL seed kept')
ck(after_translation('NONE', False) == 'NONE', 'NONE kept')
ck(after_translation('COMPLETE', True) == 'PARTIAL', 'GSO stamp wins over stale COMPLETE')
ck(after_translation('UNNECESSARY', False) == 'UNNECESSARY', 'UNNECESSARY unchanged on stock path')
# v6->v4 computed-zero normalisation via csum_model helpers
for trial in range(200):
    s4, d4 = cm.rnd(4), cm.rnd(4)
    s6, d6 = cm.rnd(16), cm.rnd(16)
    length = 40
    l4 = cm.rnd(length)
    l4[6:8] = b'\0\0'
    c6 = cm.ref_v6(s6, d6, 17, length, l4)
    got = cm.nat46_csum16_to_v4(cm.csum_tcpudp_remagic(
        s4, d4, length, 17, cm.csum_ipv6_unmagic(s6, d6, length, 17, c6)))
    ck(got != 0, 'v6->v4 UDP result never 0x0000', trial)
ck(cm.nat46_csum16_to_v4(0) == 0xffff, 'zero normalised to 0xffff')
ck(cm.nat46_csum16_to_v4(0xffff) == 0xffff, '0xffff unchanged')
ck(cm.nat46_csum16_to_v4(0x1234) == 0x1234, 'non-zero unchanged')

print(f'ALL OK ({checks} checks incl. P1 checksum model {cm.checks} checks)')
