# Blind panel — comparative synthesis

> **⚠ Not evidence — historical, orphaned until now.** This file records a
> pre-implementation panel of five independent reviewers' *proposals*. It was
> not linked from the layout/README until the link was added in README
> "Known limits" (the layout listing itself is inside a code fence), and
> is referenced only so it is not mistaken for measurement or validation data. Convergence of opinions is
> not a result: the measured claims live in `docs/BENCHMARKS.md`, and several
> statements below ("GSO deferred", "single-pass hook not adopted") were
> **superseded** by P4/P6, which were in fact implemented and measured. Read
> it as design history only.

Five independent reviewers were asked, without seeing each other's answers, for the five patches
they would write to reduce nat46 CPU cost on this target. Their raw reports are intentionally **not**
included here; this is the comparison used to choose the adopted stack.

Reviewers: **DeepSeek Flash**, **Muse Ember 1.1 Free**, **SubQ Savant 1.4 Free**, **Step 5**,
**Seaglass Alpha**. (A sixth invited model was unavailable.)

## Side-by-side proposals

| Reviewer | #1 | #2 | #3 | #4 | #5 |
|---|---|---|---|---|---|
| DeepSeek Flash | GSO/TSO + per-CPU stats | In-place skb | RCU instead of mutex (in softirq!) | Single-pass netfilter hook + `dst_output` | Incremental v4→v6 checksum |
| Muse Ember | Single-pass netfilter hook | In-place skb (COW) | GSO/GRO passthrough (only if GRO measured) | Incremental v4→v6 checksum | RCU/kref instance lookup |
| SubQ Savant | GSO/offload-aware (+ checksum as P1a) | In-place zero-copy | RCU + per-CPU stats | Rule fast-path | Netfilter-hook translator |
| Step 5 | RCU lifecycle | In-place + COW + ownership | `NETIF_F_SG` / non-linear header-only | Incremental v4→v6 with fallbacks | Precompiled rule fast-path |
| Seaglass Alpha | No-copy hot path / in-place shift | Incremental v4→v6 checksum | RCU + immutable instance + COW | GSO-aware translation | `nat46debug_dump()` early return |

## Convergence with the adopted stack

Three ideas appeared in **all five** reports. They became the three commits of this branch:

| Convergent idea | Reviewers | Adopted as |
|---|---|---|
| Remove `skb_copy()`/`pskb_expand_head()`, translate in place with explicit ownership | 5/5 | **P3** — in-place translation, snapshot of `iphdr`/`ipv6hdr`, `-EINPROGRESS` ownership contract, copy fallback, upstream bounds/IHL safety fixes |
| Replace per-packet `mutex`/refcount with RCU on the read side, copy-on-write config on the write side | 5/5 | **P2** — `rcu_read_lock()`/`rcu_dereference()` in both input paths, swap + `synchronize_rcu()` in control path |
| Replace full-payload `csum_partial()` for v4→v6 with an incremental checksum | 5/5 | **P1** — pseudoheader unmagic/remagic via `csum16_upd()`, ICMP fixup delta folding, UDP `0`/`0xffff` and non-first-fragment fallbacks |

This agreement is the main reason the patch series is considered low-regression-risk: independent
analyses of the same source at the same pin converged on the same three changes. The implementation
chosen here is the conservative version of each idea (explicit fallbacks, no new netdev feature
flags, no changes to netfilter ordering).

The measured outcome is consistent with the relative ranking in the reports: P3 is the largest
single contributor, P1 matters mostly for upload (v4→v6), and P2 matters most with multiple streams.

## Ideas considered but not adopted

### GSO/GRO passthrough — next iteration

Four reviewers put a GSO-aware datapath high (DeepSeek #1, SubQ #1, Muse #3, Seaglass #4; Step 5's
`NETIF_F_SG` is a related but narrower variant). Their estimates are explicitly **bimodal**: large
gain only if GRO aggregation is really active on the translated path, zero otherwise.

GRO **is** active on this target (Tailscale reported suboptimal UDP GRO on `map-wan6_4`), so this is
the most promising follow-up — but none of the reviewers could verify the actual `SKB_GSO*` types,
`gso_size`, `CHECKSUM_PARTIAL`/`CHECKSUM_UNNECESSARY` state or the segment multiplier on the real
packets. Declaring `NETIF_F_*` flags without converting checksum handling would silently produce
wrong checksums. **Deferred to a dedicated patch** with a pcap/segment-level test plan. This series
deliberately leaves `validate_xmit_skb()` segmentation untouched.

### Single-pass netfilter hook — P6 candidate

DeepSeek #4, Muse #1 and SubQ #5 proposed moving the translation into a `PRE_ROUTING` hook (or a
`dst_output` path) to avoid the second full L3 traversal. This is the structurally largest possible
win, but it changes the order of conntrack, DNAT, FORWARD chains and qdisc. Muse explicitly warns
that deriving the PSID from the *pre*-NAT port produces wrong mappings, and all three flag the risk
of bypassing firewall semantics. Not adopted; kept as a future architectural change.

### `csum_diff` / `inet_proto_csum_replace_by_diff` variant of P1

DeepSeek proposed expressing the v4→v6 delta with `csum_partial()` over the address words plus
`inet_proto_csum_replace_by_diff(..., pseudohdr=true)`, and similarly collapsing the v6→v4 loop.
The adopted P1 instead uses the module's existing `csum16_upd()` convention with explicit word
updates. Reasons: the adopted form was verified against a full recomputation on 25,003 model cases;
it folds the ICMP type/code/pointer/MTU fixup delta explicitly; it handles both UDP `0x0000` and
`0xffff`; and it avoids the `CHECKSUM_COMPLETE`/`skb->csum` and inner-ICMP-packet pitfalls that the
same reviewer listed as risks of the helper-based variant.

### Rule fast-path / precompiled MAP rules

SubQ #4 and Step 5 #5 proposed special-casing `style=NONE`/1:1 mappings. With `npairs=1` the rule
scan is a handful of `memcmp`/`memcpy` operations (tens of ns) out of ~28 µs per packet: well under
1–2 %. Seaglass explicitly declined to put it in a top five without `perf` data. Not adopted.

### Debug/statistics micro-optimisations

`nat46debug_dump()` early return (Seaglass #5), `dev->stats` per-CPU counters and `csum16_upd()`
tweaks were proposed as small wins; Muse estimated all of them below 1 %. The only related change
taken here is inside P3: an always-executed `nat46debug(0, "Too big IP len: ...")` was demoted to
level 1 because `debug >= 0` is always true, producing a printk per oversized packet. This was a
robustness fix, not a measured speed-up.

## False positives explicitly discarded

* **"The copy itself explains most of the cost."** Step 5's quantitative check: a linear 1.5 KiB
  copy at 2–5 GB/s costs ~0.3–0.75 µs, versus ~28 µs CPU per packet at the observed rate. The real
  saving from P3 comes from avoiding allocation, cache misses and the second pass over the buffer —
  not from the `memcpy` bandwidth. P3's estimate was therefore kept at 6–12 core-s/GB, not the
  50–70 % claimed by one reviewer for GSO alone.
* **"GRO accounts for 50–70 % of the cost."** Plausible but unmeasured: the segment multiplier and
  GSO type distribution on this exact path were never captured. Kept as a hypothesis for the next
  iteration, not used to justify a feature-flag change in this series.
* **"Just set `NETIF_F_SG`/`NETIF_F_HW_CSUM`/`NETIF_F_GSO`."** All reviewers warn against this
  without a full checksum/segment implementation; `validate_xmit_skb()` would stop segmenting and
  completing checksums for code that cannot handle `CHECKSUM_PARTIAL` or frag lists. Not adopted.
* **XDP/eBPF or PPE hardware offload of the translated half.** Discarded by SubQ and Muse: the
  MT7986 driver's XDP support and the PPE's MAP-T awareness are unverified, and both approaches risk
  bypassing conntrack/NAT44 and firewall semantics.
* **`skb_clone()` instead of `skb_copy()`.** Discarded by Step 5, SubQ and Muse: a clone shares
  header and payload, so an `pskb_expand_head()` is still needed for writes — and writing without
  it would corrupt packet sockets/tcpdump readers. P3 copies early only for shared/cloned skb.
* **"Translate in PREROUTING before NAT44."** Wrong for MAP-T: the PSID must be derived from the
  post-NAT source port. Ruled out even for the future hook design.
* **Spinlock instead of RCU.** Removes sleeping but keeps two lock acquisitions per packet and the
  same cross-core serialisation; P2 uses RCU and takes the control-path `synchronize_rcu()` cost
  outside the datapath.
* **`netif_rx()` → `ip_output()`/`netif_receive_skb()` shortcut.** Changes hook order, conntrack and
  qdisc, with recursion/lock-inversion risk. Not part of this series.
* **Micro-optimising `bitarray_copy()`/`csum16_upd()` first.** Premature without a profile; the
  structural patches absorb any such gain.
