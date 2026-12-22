# GSO passthrough notes (patch 004)

Technical synthesis for `nat46: GSO passthrough for TCP superpackets`
(`patches/04923c5/004-gso-passthrough-final.patch`): what the patch does, why a
second, external condition (`rx-gro-list off`) is required for it to trigger
at all, what evidence settled the diagnosis, and what remains to verify.
Measurements are summarised in [BENCHMARKS.md](BENCHMARKS.md); kernel
references are to mainline 6.12 plus the OpenWrt local patches noted inline.

## Result in one paragraph

On a MAP-T 1:1 target (MediaTek Filogic, OpenWrt 25.12.6, kernel 6.12.112),
single-flow TCP IPv4 download drops from **18.7 ± 1.5 core-s/GB** (verified
pure stock, 407 ± 38 Mbps, 95 % ± 14 % of one core, 1 s peak 140 %, max
172 %) through **15.4 ± 0.7 core-s/GB** (P1+P2+P3 baseline, 139 %, peak
197 %) to **10.0 ± 0.4 core-s/GB** with GSO v1 (772 ± 92 Mbps, 95 %, peak
123 %, −35 % vs P1+P2+P3 and −47 % vs stock) and **10.3 ± 0.9 core-s/GB**
with the final patch (GSO v2: 686 ± 82 Mbps, 85 %, peak 126 %). In short,
stock → GSO v2 is **18.7 → 10.3 core-s/GB (−45 %)** with throughput
407 → 686 Mbps (+69 %) in the 2026-12-12 runs. Throughput is
server-variable (P1+P2+P3 and GSO ranges overlap; no deterministic
speed-up is claimed); the robust claim is CPU per GB. Multi-stream
download with GSO measured 870 ± 14 Mbps at 99 % of one core
(9.1 core-s/GB), and native IPv6 was unchanged where measured. Upload
cannot be quantified on a 1 Gbps down / 300 Mbps up line. The full gain
appears only with GRO fraglist off on the physical RX device — see
[The fraglist trap](#the-fraglist-trap-why-the-passthrough-did-not-trigger).

## How the passthrough works

The MAP device is a virtual L3 netdev (no hardware, `hard_header_len = 0`).
Patch 004 changes both sides of the contract: the features it declares to
the core, and the translation itself.

### Declared features (`nat46_netdev_setup`)

```c
dev->needed_headroom = IPV6HDRSIZE + 8 - IPV4HDRSIZE;   /* worst v4->v6 growth */
dev->gso_max_size = 65535 + IPV6HDRSIZE;                /* 65575 */
dev->gso_ipv4_max_size = 65535 + IPV4HDRSIZE;           /* 65555 */

dev->features |= NETIF_F_SG | NETIF_F_IP_CSUM | NETIF_F_IPV6_CSUM |
                 NETIF_F_TSO | NETIF_F_TSO6 | NETIF_F_TSO_ECN |
                 NETIF_F_TSO_MANGLEID;
dev->hw_features = dev->features;
dev->vlan_features = dev->features;
```

* `SG`: superpackets stay non-linear; only fixed headers are pulled linear.
  This is what makes the `pskb_may_pull()` guards below necessary, because
  `validate_xmit_skb()` no longer linearises by segmenting.
* `IP_CSUM | IPV6_CSUM` (not `HW_CSUM`): required for `harmonize_features()`
  to keep the GSO mask, and they make `skb_csum_hwoffload_help()` leave
  `CHECKSUM_PARTIAL` TCP/UDP packets alone instead of completing the
  checksum over the whole payload inside nat46.
* `TSO | TSO6 | TSO_ECN`: exactly the `gso_type` bits the datapath converts.
* `TSO_MANGLEID`: lets `TCPV4|FIXEDID` skbs reach xmit at all
  (`net_gso_ok()` requires a feature bit per `gso_type` bit;
  `tcp4_gro_complete()` sets `FIXEDID` on ordinary DF client aggregates).
  Safe here because `gso_features_check()` strips it again for non-DF TCPv4,
  the datapath accepts `FIXEDID` only v4→v6 and drops the bit (IPv6 has no
  ID field), and v6→v4 keeps rejecting it into the fallback.
* `vlan_features = features`: `netif_skb_features()` intersects with
  `vlan_features` for still-tagged skbs; the registration default
  (HIGHDMA only) would strip SG/CSUM/TSO and force segmentation of an
  otherwise eligible superpacket. nat46 ignores `vlan_all` (data is already
  at IP level), so mirroring is a no-op in the normal untagged case.
* `gso_max_size` values: the `alloc_netdev` default (65536) would segment a
  maximum-size IPv6 aggregate (65535 + 40) before xmit. The datapath still
  bounds the v6→v4 `tot_len` overflow explicitly.
* Deliberately **not** declared: `GSO_ROBUST` (DODGY), `GSO_UDP_L4`, SCTP and
  `FRAGLIST` — skbs of those types are segmented before xmit and keep the
  historical behaviour by construction.

### Eligibility: plain TCP only (`nat46_gso_tcp_eligible`)

* `skb_is_gso()`, `gso_size != GSO_BY_FRAGS`, `gso_size >= sizeof(tcphdr)`;
* `gso_type` contains the family bit (`TCPV6` for v6→v4, `TCPV4` for v4→v6)
  and nothing else beyond optional `SKB_GSO_TCP_ECN` (plus `FIXEDID` for
  v4→v6 only, dropped in the conversion). DODGY/PARTIAL/FRAGLIST/tunnel/
  SCTP/UDP bits are rejected;
* no `frag_list`, no `encapsulation`, no `remcsum_offload`;
* checksum state is `CHECKSUM_PARTIAL` with `csum_offset` at
  `tcphdr.check`, or `CHECKSUM_UNNECESSARY` with `csum_level == 0`.
  `CHECKSUM_NONE/COMPLETE` never arrive here (`netif_needs_gso()` segments
  them earlier). For `PARTIAL`, `csum_start` is validated (non-negative, at
  or after the network header, whole TCP header inside the linear head) and
  the transport header is **re-derived from it** — on forwarded/GRO paths
  `transport_header` is not guaranteed to point at the TCP header, while
  both the port lookup and `tcp_gso_segment()` dereference it;
* directional guards: L4 protocol is TCP; v6→v4 aggregate fits the 16-bit
  IPv4 total length after the 40→20 byte shrink and `skb->len` covers
  exactly header + aggregate; v4→v6 is unfragmented with `skb->len ==
  tot_len`; TCP header linearisable.

### One translation, new-family seed

For an eligible superpacket the datapath translates a single outer header,
converts `gso_type` preserving ECN, and leaves `gso_size`/`gso_segs`
untouched (they are L4 quantities, invariant under the 40↔20 byte header
change). Whatever `th->check` held is discarded; at the end the datapath
installs the seed for the **new** family at the aggregate length —
`~csum_tcpudp_magic()` for IPv4, `~csum_ipv6_magic()` for IPv6, the same
value `tcp4/6_gro_complete()` writes — with `ip_summed =
CHECKSUM_PARTIAL`, `csum_start` at the transport header and `csum_offset`
at `tcphdr.check`. The aggregate L4 length is identical in both families,
so the pseudoheader length term cancels and **no payload byte is read**;
the downstream segmenter (`tcp_gso_segment()`) or a hardware TSO derives
every segment from that seed.

Corollary, also in the patch: single segments carrying
`CHECKSUM_PARTIAL` (TCP and UDP, both directions) must not pass through the
complete-checksum incremental helpers — their checksum field is a partial
seed, not a sum. Those branches now install the new family's seed from
scratch; the residual full recomputation (UDP zero checksum) sums over the
frags with `skb_checksum()` instead of reading past the linear head.

### Explicit fallback and hardening

Any other GSO skb reaching xmit is segmented inside nat46
(`skb_gso_segment(skb, 0)` — features 0 forces full segmentation, so the
recursive calls see plain skbs and cannot re-enter the fallback) and each
segment goes through the existing per-segment translation. Correct
everywhere, gain zero: exactly the pre-patch behaviour, moved in-module.

With `SG` declared, `validate_xmit_skb()` no longer guarantees linear
headers, so the patch adds `pskb_may_pull()` before IP, fragment, TCP/UDP
and ICMP header accesses, and mandatory linearisation of the inner packet
for ICMPv6 errors (the fixup memmoves over it). These are safety guards
made necessary by the feature declaration, not optimisations.

## The fraglist trap: why the passthrough did not trigger

Declaring the features above is necessary but not sufficient. Symptom on the
test target: features read back correctly, yet nat46 logged neither
passthrough nor fallback and xmit saw only single segments.

The download path (kernel 6.12) has exactly two points that can segment a
GSO skb before `nat46_netdev_xmit()`: `ip6_finish_output_gso()` (single
segment larger than the route MTU) and `validate_xmit_skb()` /
`net_gso_ok()` (feature-mask failure). The MTU on the virtual device was
already far above segment size and raising it changed nothing — a mask
failure, not a length failure. `ip6_forward()`, conntrack and defrag never
segment (they drop, declassify the checksum state, or pass through), and
`ip_summed` handling in the forward path does not rewrite `gso_type`.

The mask failure came from OpenWrt's **GRO fraglist being on by default**.
The local patch `600-net-enable-fraglist-GRO-by-default` promotes
`NETIF_F_GRO_FRAGLIST` from `SOFT_FEATURES_OFF` to `SOFT_FEATURES`, so every
device registers with `rx-gro-list: on` (mainline defaults it off). GRO runs
on the physical RX device before VLAN demux; for forwarded flows there is
no local TCP socket, so `tcp6_check_fraglist_gro()` (`is_flist = !sk`)
builds fraglist aggregates: `gso_type = FRAGLIST|TCPV6`, payload in
`frag_list` as whole IP packets. `net_gso_ok()` then requires the
`GSO_FRAGLIST` (and `FRAGLIST`) feature bits, which nat46 deliberately does
not declare, and `validate_xmit_skb()` segments before xmit — every time.

A fraglist superpacket is **not** translatable in place: each `frag_list`
member carries its own complete IP header (potentially different routes).
Declaring `FRAGLIST` on nat46 would only move the segmentation into xmit
(the fallback above) with no gain. The correct fix is upstream of nat46:
stop producing fraglist aggregates on the RX device.

Discriminating test (no rebuild needed):

```sh
ethtool -k <rx-dev> | grep -i fraglist        # expect: rx-gro-list: on
ethtool -K <rx-dev> rx-gro-list off           # alias: gro-fraglist off
tcpdump -i <map-dev> -nn -c 20                # superpackets > WAN MTU appear
dmesg | grep 'GSO TCPv6 passthrough'          # debug level 2
```

With the toggle off, aggregates are classic GRO (`TCPV6[+ECN]`,
`CHECKSUM_PARTIAL`, payload in frags), satisfy the eligibility contract,
and are translated once — this is the configuration behind the measured
−35 % vs P1+P2+P3 (−45 % vs verified stock). Rollback of the toggle alone:
`ethtool -K <rx-dev> rx-gro-list on`.
Runtime feature readback on the test target (`features = 0x20000000154813`
with the high `GRO_FRAGLIST` bit inherited at registration) matched the
declared set throughout, excluding stale-module / ethtool-toggle /
`gso_max_size` explanations; packet captures showed multi-segment
aggregates on the RX device and only single segments on the MAP device
with fraglist on, localising the segmentation between the two observation
points.

Persistence: `scripts/10-nat46-gro-fraglist` (install as
`/etc/hotplug.d/iface/10-nat46-gro-fraglist`, executable) applies
`rx-gro-list off` on interface up events — but since the robustness branch it
no longer sweeps a hard-coded WAN+LAN+AP list by default (that also dropped
fraglist GRO for unrelated traffic on shared LAN/AP devices). Devices are
configured explicitly: `DEVS=...` in `/etc/nat46-gro-fraglist.conf` (or
`NAT46_GRO_DEVS`); without configuration only the hotplug event's `DEVICE` is
touched, and with neither it refuses (exit 2) touching nothing. An explicitly
empty list means "configured, do nothing". It is idempotent and a logged
no-op when `ethtool` is absent; a present device that cannot be set/verified
makes it exit 1. For the documented GL-MT6000 deployment set e.g. `DEVS="eth1"`
and add AP devices only deliberately, after measuring.

## Risks and caveats

* **`rx-gro-list off` is per physical device, not per flow.** OpenWrt
  defaults fraglist GRO on because it helps generic forwarded/bridged
  traffic. Disabling it penalises other forwarded traffic on the same RX
  device outside flowtable/PPE offload. Measure non-MAP forwarding
  before/after before making the toggle permanent on a shared device.
* **Trusting GSO features on a virtual device.** No hardware will segment;
  the software segmenter (or the in-module fallback) does. Downstream
  consumers that assume linear single skbs (old qdiscs, SQM, accounting
  modules) may silently linearise or segment and erase the gain — enabling
  generic flow-offload or SQM across the MAP device needs a re-measure,
  not an assumption of neutrality. Keep MAP traffic out of the flowtable,
  as the fw4 template in `scripts/` already does.
* **Runtime feature drift.** A firmware script toggling offloads
  (`ethtool -K <map-dev> tso off`/`gso off`) reopens the
  "features in source, segmentation anyway" symptom in another form.
  Quick check: `ethtool -k <map-dev>` against the declared set.
* **Fragments and ICMP keep historical paths.** Passthrough is TCP-only
  without a fragment header; real IPv6 fragments, ICMP errors with inner
  packets and non-TCP traffic follow the pre-existing code with the new
  linearisation guards. Bulk benchmarks do not exercise them.
* **Measurement limits.** Throughput is server-dependent (ranges overlap;
  no speed-up claim). Only single-flow IPv4 download was measured with
  GSO; the v4→v6 direction shares the logic but awaits its own numbers,
  and the 300 Mbps upload line cannot quantify an upload CPU gain.

## Open gates before promotion

1. Functional: DF ping and PMTU probes both directions (probe at path MTU
   and beyond must yield ICMP too-big, not silence or black holes);
   mixed TCP/UDP port-forwards under concurrent MAP bulk load;
   checksums with GSO/GRO/checksum offloads off (exercises the fallback;
   verify downloaded-file hashes); real fragments and ICMPv6 errors.
2. Persistence: cold-boot validation of the hotplug script with the new
   configurable device list (values after reboot and after interface bounce,
   no repeated WARNING/ERROR logs). The branch build was installed and
   exercised live on 2026-12-22 (netifd config/insert, ping/download, paired
   benchmark with `rx-gro-list off`), but a dedicated cold-boot pass and the
   no-configuration refusal path are still owed on hardware.
3. Measurements: single-flow upload and the non-MAP forwarding impact of
   `rx-gro-list off` (see above).

## Source references (kernel 6.12)

| Point | Location |
|---|---|
| OpenWrt fraglist-GRO default | `600-net-enable-fraglist-GRO-by-default.patch` (generic hack patches); mainline `include/linux/netdev_features.h` |
| Registration feature defaults | `net/core/dev.c` (`features \|= SOFT_FEATURES`, `vlan_features`) |
| Fraglist GRO socket test / type | `net/ipv6/tcpv6_offload.c` (`is_flist = !sk`; `FRAGLIST\|TCPV6`) |
| Classic GRO partial seed | `net/ipv6/tcpv6_offload.c`, `net/ipv4/tcp_offload.c` (`tcp4/6_gro_complete`) |
| Pre-xmit segmentation points | `net/ipv6/ip6_output.c` (`ip6_finish_output_gso`); `net/core/dev.c` (`validate_xmit_skb`, `net_gso_ok` via `netdevice.h`) |
| This patch | `nat46/modules/nat46-netdev.c` (features), `nat46/modules/nat46-core.c` (`nat46_gso_tcp_eligible`, fallback, seed rewrite) |
