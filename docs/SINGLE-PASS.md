# Single-pass download fastpath (patch 006, optimisation P5)

Technical notes for `nat46: single-pass fastpath for MAP-T download`
(patch file `patches/006-singlepass-download.patch`, sha256
`4ec45a8b8ab3391b8bb740365412ac085286570e3a4d4c56a26ef6a2b170c661`,
693 lines, 6 files, diffed against the P1+P2+P3+GSO base on stock
`04923c5`; patch numbering in this branch skips 005). This is an
experimental, **download-only** prototype: it is built and staged-tested
(see below), but the robustness suite in [ROBUSTNESS-TODO.md](ROBUSTNESS-TODO.md)
is still open. Measurements are summarised in [BENCHMARKS.md](BENCHMARKS.md).

## Result in one paragraph

On the validated target (OpenWrt 25.12.6 / mediatek-filogic, kernel
6.12.112, MAP-T 1:1 with `map-wan6_4` on the `eth1.101` underlay),
single-flow IPv4 download, on the official r5 battery (2026-12-12,
same-version A/B toggling only the binding, 5 runs per arm), drops
from **10.2 ± 0.9 core-s/GB** with the single-pass binding off
(87 % ± 14 % of one core) to **8.9 ± 1.1 core-s/GB** with the
single-pass fastpath enabled (87 % ± 21 % of one core), against
**18.7 ± 1.5 core-s/GB** for verified pure stock (the earlier
GSO-only build measured 10.3 ± 0.9 core-s/GB). That is **−13 % vs
the same r5 build with the binding off** and ≈ −52 % vs stock.
Multi-stream IPv4 download (4 connections, binding on) measured
**873 ± 28 Mbps** at 101 % ± 11 % of one core (9.2 ± 0.7 core-s/GB).
Throughput remains server-dependent (Mbps differences between
configurations are inside the noise; core-s/GB is the robust
signal — see [BENCHMARKS.md](BENCHMARKS.md)), and upload remains
capped by the ~300 Mbps line, so no upload gain is demonstrable on
this line. The gain is
modest next to the GSO step because GSO superpackets deliberately
take the fallback xmit path below; what the fastpath removes is the
entire first IPv6 giro (routing lookup, IPv6 conntrack/FORWARD/
POST_ROUTING, `dev_queue_xmit` on the MAP device and the backlog
round-trip) for plain non-GSO packets. Upload is not accelerated
(see [Upload](#upload-is-deliberately-not-accelerated)).

A paired A/B at line rate later showed that P5's own gain is small and
not statistically significant; the validated gain is P6's -6.1 %
(see [GSO aggregates](#gso-aggregates-patch-007-adopted)).

## How it works

### Hook placement

A per-netns netfilter hook on `NFPROTO_IPV6 / NF_INET_PRE_ROUTING` at
priority **−250** (`NF_IP6_PRI_CONNTRACK − 50`):

* after IPv6 defrag (`NF_IP6_PRI_CONNTRACK_DEFRAG`, −400, verified in
  upstream `net/ipv6/netfilter/nf_defrag_ipv6_hooks.c`): reassemblable
  fragments arrive already reassembled, exactly as they do today at
  routing time, so fragment semantics are unchanged;
* after raw (−300): raw-table rules keep applying to handled packets;
* before IPv6 conntrack (−200): handled packets never create an IPv6
  conntrack entry that translation would discard; the IPv4 conntrack
  is created after reinjection, in the IPv4 giro.

### Translation and reinjection

Eligible packets are translated IPv6 → IPv4 in place, reusing the P3
conversion, and reinjected synchronously with `netif_receive_skb()`
with `skb->dev = map-wan6_4` and `skb->protocol = ETH_P_IP` — the same
device/protocol the packet has today after `netif_rx()` from
`nat46_netdev_xmit()`. The packet then enters the one remaining IPv4
giro (PREROUTING conntrack/DNAT → routing → FORWARD → LAN) with the
same `iifname "map-wan6_4"` fw4 sees on the stock path; no fw4 rule
migration is needed. Reinjecting on the WAN underlay instead would
silently change that iifname and break the zone rules, so it is
deliberately not done.

No recursion is possible by construction: the hook is registered for
IPv6 only, the reinjected skb is IPv4 on the MAP device, the wrapper
checks `state->in` against the bound underlay ifindex and rejects the
MAP device itself, `nat46_v6_fastpath()` rejects `skb->dev ==
nat46dev`, and a binding whose underlay is the MAP device is refused
at bind time. Nested RCU read sections are the only locking taken on
the datapath; no sleeping lock is acquired.

### Runtime binding

The fastpath is off until explicitly bound at runtime through the
existing control file:

```sh
echo "wan map-wan6_4 eth1.101" > /proc/net/nat46/control   # bind
echo "nowan map-wan6_4"       > /proc/net/nat46/control   # unbind
```

One binding per netns `{underlay ifindex, MAP device}` is published
with `rcu_assign_pointer()` under a bind lock plus
`synchronize_rcu()`; device destroy and netns exit unbind first, so
readers never dereference a freed device. `nf_defrag_ipv6_enable()`
is taken lazily at first bind and released at unbind (refcounted
per netns upstream, so it does not disturb an IPv6 conntrack that
already enabled defrag). The IPv6 route to the MAP prefix stays in
place: all fallback traffic still needs it. [`scripts/20-nat46-singlepass`](../scripts/20-nat46-singlepass)
is the hotplug that binds on `wan6_4` ifup and unbinds on ifdown
(idempotent rebind, no-op without the control file or the device).

If the underlay is recreated with a new ifindex the binding silently
stops matching and traffic falls back to the stock path until
rebound; that is a deliberate fail-safe, not an error path.

## Strict scope and fallback

The fastpath handles a packet only if **all** pre-checks pass
(read-only, before any mutation): input device is the bound underlay
(by ifindex), `ETH_P_IPV6`, host unicast, not shared/cloned, no
`skb->next`, no GSO, no fraglist, no VLAN tag still present, no
encapsulation/remcsum/nested-checksum state, no dst already attached,
valid IPv6 header, `nexthdr` is plain TCP or UDP, neither address
multicast or link-local, L4 header linear, and both addresses
translate under this instance's rules (`pairs_xlate_v6_to_v4_outer`:
destination via the local rule, source via the remote rule).

Everything else returns `NF_ACCEPT` with the skb semantically
untouched (possible `pskb_may_pull()` linearisation aside) and takes
the byte-identical stock path (IPv6 route → MAP xmit → P3
translation):

| Case | Why it falls back |
|---|---|
| ICMPv6 (errors with inner packet, echo) | Inner-packet fixup/PTB logic stays in the slowpath only |
| Fragments | Reassemblable fragments are handled after defrag as today; residual/non-first fragments keep the per-fragment xmit translation. The pre-existing fragment limitation (see README) is unchanged |
| GSO/GRO superpackets, fraglists | Left to the GSO passthrough/segmentation fallback in xmit; translating a superpacket in the hook would break IPv4 conntrack assumptions |
| Outside the MAP domain, native IPv6, router-local destinations | MAP-domain match is the definition of the handled set |
| Multicast/link-local/non-host packets | Never translated |
| Cloned/shared skbs (e.g. with a packet tap active) | In-place rewrite requires an unshared skb; the xmit path copies as today |
| Extension headers, ESP/AH, tunnels, packets with a dst already attached | Out of the strict plain-TCP/UDP scope |
| Hairpin oddities | Conservative fallback |

### Checksum contract

* `CHECKSUM_PARTIAL`: the field holds a seed, not a complete
  checksum, so the incremental helpers must not be applied to it.
  The seed is validated before the commit point (`csum_offset` at the
  L4 check field, `csum_start` exactly at the plain L4 header, whole
  L4 header linear); any mismatch falls back untouched. A valid seed
  is replaced with the IPv4 seed `~csum_tcpudp_magic(...)` and
  `ip_summed`/`csum_start`/`csum_offset` are re-stamped for the IPv4
  layout.
* `CHECKSUM_NONE`/`COMPLETE`/`UNNECESSARY`: the field holds a complete
  checksum and is transformed incrementally as P1/P3 do. After
  translation `ip_summed` is forced to `CHECKSUM_NONE` and `skb->csum`
  cleared: the original validation claim referred to the IPv6 layout
  and does not survive translation (forwarded packets pay nothing for
  this; locally delivered packets are revalidated by the IPv4 stack).
  This is stricter than the stock path, which propagates `ip_summed`.

## Upload is deliberately not accelerated

Upload keeps the stock xmit path. MAP translation in the
v4 → v6 direction must run **after** NAT44 SNAT: the SOURCE address
is built from the PSID extracted from the *post-SNAT* source port, so
translating in IPv4 PREROUTING (before SNAT) would encode the wrong
PSID for the usual MAP styles. Any future upload hook would have to
sit in IPv4 POST_ROUTING after `NF_IP_PRI_NAT_SRC`; that is not part
of this patch.

## Verified gates

* **Defrag priority (−400)**: verified in upstream v6.12
  (`nf_defrag_ipv6_hooks.c` registers `NF_IP6_PRI_CONNTRACK_DEFRAG`;
  the UAPI header defines it as −400, raw −300, conntrack −200). The
  −250 hook therefore runs after defrag and raw, before conntrack.
* **Exported symbols**: verified in the 6.12.112 SDK `Module.symvers`
  — `netif_receive_skb` (`EXPORT_SYMBOL`),
  `nf_defrag_ipv6_enable/disable` (`EXPORT_SYMBOL_GPL`, from the
  `nf_defrag_ipv6` module nat46 already depends on), plus the GPL
  route/cache helpers evaluated for the rejected upload variants.
  `ip_rcv`/`ip6_rcv` are not exported, which is why reinjection uses
  `netif_receive_skb()`. The module is GPL-licensed, so the GPL
  exports are usable and no new module dependency is added.
* **fw4 audit** (read-only audit of the real ruleset, 2026-12-12):
  handled downloads still see, after reinjection and unchanged, the
  IPv4 PREROUTING conntrack/DNAT (so DNAT port-forwards apply), the
  IPv4 `forward_wan` chain, the TCP MSS clamp in `mangle_forward`,
  and the IPv4 Tailscale chains. Skipped are only IPv6 chains with
  no effect on MAP-domain traffic (empty raw/mangle PREROUTING,
  IPv6 dstnat containing only `nfproto ipv4` rules, IPv6 conntrack
  entries that translation discarded anyway). Caveat: this is a
  snapshot of one ruleset — a future IPv6 PREROUTING rule matching
  MAP-domain traffic must be re-audited before binding, and `nowan`
  remains the kill switch.

## Build and staged validation

Built in the OpenWrt 25.12.6 SDK (`mediatek/filogic`), `EXIT=0`, zero
warnings on the nat46 sources:

| Artifact | Value |
|---|---|
| `nat46.ko` | 368440 bytes, sha256 `09b7a3662473e196d510b34df5c0c258c2b34efafbe23124980db7614a76f77c` |
| vermagic | `6.12.112 SMP mod_unload aarch64` |
| depends | `nf_defrag_ipv6` |
| definitive install package | `kmod-nat46-6.12.112.2025.04.23~04923c51-r5.apk`, sha256 `faad2532691c6c24c5ce449fba5ba4b6b04c62e34d00db40704017c90dcada40` |

Binaries are not committed (see `.gitignore`); hashes are documented
instead. Staged on the router (then restored, and later installed
definitively with the hotplug binding at boot) and verified:
clean bind/unbind; traffic, DNS and DF ping OK; traceroute with ICMP
time-exceeded OK; upload via the fallback path OK; 12 bind/unbind
cycles under 6 parallel downloads with no warning or oops; DHCPv6
`ifup` after restore OK. Single-flow and multi-stream measurements
are in [BENCHMARKS.md](BENCHMARKS.md).

## Limits and open work

* Download-only. Patch 007 (adopted) extends the hook to
  classic-GRO TCP aggregates; plain non-GSO TCP/UDP and those
  aggregates are handled, while ICMPv6, fragments, fraglist and
  ineligible GSO keep the stock/P4 path (with `rx-gro-list off` they
  still benefit from patch 004, just not from this hook).
* Fragments keep their pre-existing behaviour; this patch neither
  fixes nor worsens the known fragmented-traffic limitation.
* The runtime hook costs a fast ifindex check on every IPv6 packet
  of the netns and a MAP-domain match attempt on underlay traffic;
  with no binding the cost is a single RCU dereference + compare.
* Robustness items are **not** yet done and must not be read as
  verified: inbound port-forward from an external source, a 30–60 min
  mixed-traffic soak with periodic bind/unbind, operation with RPS
  enabled, ICMPv6 errors with inner packets, fragment verification,
  end-to-end DNAT/MAC-block/DNS-block validation, and a test with
  IPv6 re-enabled on the LAN. See [ROBUSTNESS-TODO.md](ROBUSTNESS-TODO.md)
  for the objective and pass criterion of each.

## GSO aggregates (patch 007, adopted)

Patch 007 extends the hook to classic-GRO TCP superpackets: the
aggregate is translated once inside the hook (reusing
`nat46_gso_tcp_eligible()` and the P4 seed/gso_type conversion) and
reinjected with `netif_receive_skb()`, removing the v6 routing /
conntrack / FORWARD / `dev_queue_xmit` / backlog round trip for the
bulk of a download. It was built with the 25.12.6 SDK
(`6.12.112 SMP mod_unload aarch64`), staged-tested (WAN up, CE `/128`
route, ping, 0 warnings) and confirmed by the rate-limited debug line
`[nat46] fastpath GSO TCPv6`.

Validated with a paired A/B at line rate: 8 parallel HTTP streams to
an Ookla server (~880 Mbps aggregate, ~960 Mbps in the selected
windows), 1 s sampler on the router, CPU and bytes over the windows
with eth1 RX > 500 Mbps, binding toggled on/off every run on the same
module, 6+6 pairs:

| Build | ON | OFF | Delta (95 % CI) | t | Effect |
|---|---|---|---|---|---|
| 007 (P5+P6) | 8.76 | 9.33 | -0.57 +- 0.26 | -4.8 | **-6.1 %** |
| P5 only | 9.28 | 9.17 | +0.11 +- 0.25 | +1.1 | +1.2 % (ns) |

The plain fastpath (P5) alone has no measurable effect; the gain
comes from the GSO fastpath, and P6 requires P5. Earlier
block-ordered comparisons (CLI: 12.93 / 12.43 / 11.61; 4 streams:
11.40 / 11.13 / 10.67) are not evidence: in both the last block won
regardless of the variant, because of a monotonic time trend. Only
the paired design is used.

Decision: **adopted** as `kmod-nat46 r6`. The GSO-specific robustness
cases (aggregates under bind/unbind, ECN, DNAT, RPS, MSS boundary)
are in [ROBUSTNESS-TODO.md](ROBUSTNESS-TODO.md).
