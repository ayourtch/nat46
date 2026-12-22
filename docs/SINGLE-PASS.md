# Single-pass download fastpath (patch 006, optimisation P5)

Technical notes for `nat46: single-pass fastpath for MAP-T download`
(patch file `patches/04923c5/006-singlepass-download.patch`, sha256
`4ec45a8b8ab3391b8bb740365412ac085286570e3a4d4c56a26ef6a2b170c661`,
693 lines, 6 files, diffed against the P1+P2+P3+GSO base on stock
`04923c5`; patch numbering in this branch skips 005). This is an
experimental, **download-only** prototype: it is built and staged-tested
(see below), but the robustness suite in [ROBUSTNESS-TODO.md](ROBUSTNESS-TODO.md)
is still open. Measurements are summarised in [BENCHMARKS.md](BENCHMARKS.md).

## Result in one paragraph

**The result that stands is the paired wire-based A/B at line rate** (2026-12-12, same
build, binding toggled every run, 6+6 pairs, 8 streams, `eth1` RX > 500 Mbps windows):
P5+P6 **8.76 vs 9.33 core-s/GB (−6.1 %, 95 % CI ±0.26, t = −4.8)**; **P5 alone
9.28 vs 9.17 (+1.2 %, not significant)**. The earlier single-flow battery's **−13 % for
P5 alone is historical and not confirmed** by this paired test (block-ordered runs were
confounded by a monotonic time trend); do not cite it as the P5 result. Full tables and
the wire/payload labelling are in [BENCHMARKS.md](BENCHMARKS.md).

On the historical validation target (OpenWrt 25.12.6 / mediatek-filogic, kernel 6.12.112,
MAP-T 1:1 with `map-wan6_4` on the `eth1.101` underlay, r5 battery 2026-12-12), single-flow IPv4
download with the binding on measured 8.9 ± 1.1 core-s/GB vs 10.2 ± 0.9 off (87 % of one
core both arms) against 18.7 ± 1.5 for verified pure stock; multi-stream (4 connections,
binding on) measured 873 ± 28 Mbps at 9.2 ± 0.7 core-s/GB. Those single-flow rows are
plausibly payload-based (`curl` bytes; raw data outside this repo) while the paired rows
above are wire-based — see BENCHMARKS.md. Throughput remains server-dependent, and upload
remains capped by the ~300 Mbps line, so no upload gain is demonstrable here. What the
fastpath removes is the entire first IPv6 giro (routing lookup, IPv6 conntrack/FORWARD/
POST_ROUTING — see the explicit netfilter scope under [Hook
placement](#hook-placement) — `dev_queue_xmit` on the MAP device and the backlog
round-trip) for plain non-GSO packets; GSO superpackets take the P6 path in the same hook.

> **Branch status (`fix/nat46-robustness`, current as of 2026-12-22):** the robustness
> fixes described below (netfilter-scope guarantees, local-destination exclusion,
> binding hardening, `/proc` status and error propagation) are in commits
> `22a3d4e`/`5f41cdc`/`f73c375` and the **currently installed build is r10** on
> OpenWrt 25.12.7 / kernel 6.12.122 (`kmod-nat46-6.12.122.2026.12.22~9cf26317-r10`,
> `/lib/modules/6.12.122/nat46.ko` sha256
> `95da4fc324e33e8507d90b4f97ab6df8b9df5b405a2166532679de8bc3a096b3`), rebuilt from
> the **same module sources** as the earlier r9 on 25.12.6 / 6.12.112 (see
> `docs/BUILD.md`). On 2026-12-22, r10 was **validated live** for the paths exercised
> (see Limits): staged RAM load from `/tmp/modules/6.12.122` (`LD_LIBRARY_PATH=/tmp
> insmod nat46-test`), ~24 min soak (14:08:31 → 14:32:26) with real traffic
> PIA/WireGuard (download/HTTPS)
> and `# fastpath wan map-wan6_4 eth1.101` active, `apk add --no-network` + reboot,
> netifd `config`/`insert`, final state checks and the absolute benchmark (6.94 ± 0.17
> core-s/GB wire @ 965.41 ± 4.07 Mbps, parity with r9). On the historical r9 /
> 25.12.6 install, volatile swap with automatic rollback, `/proc` error propagation
> (wrong-underlay `wan`, unknown command, non-existent device remove, idempotent
> `nowan`), ping/HTTPS download and the paired/SQM benchmarks were also validated.
> The longer robustness suite stays open (see `docs/ROBUSTNESS-TODO.md`).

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

**Explicit netfilter scope for handled traffic (the −250 placement is a design
choice with firewall consequences, not an accident):** because the hook runs
before conntrack, a packet taken by the fastpath **skips the IPv6 conntrack,
mangle, FORWARD and POSTROUTING chains entirely**; the only IPv6 netfilter hooks
it still traverses are defrag and **raw PREROUTING**. After reinjection as IPv4
it traverses the full IPv4 giro (PREROUTING conntrack/DNAT → routing → FORWARD →
POSTROUTING), so IPv4 fw4 semantics (DNAT port-forwards, forward_wan, MSS clamp)
are preserved. An IPv6 rule added later that matches MAP-domain traffic would
silently not apply to fastpathed packets — re-audit before binding, and `nowan`
remains the kill switch.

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
readers never dereference a freed device. Robustness-branch hardening of
the binding (all in `nat46/modules/nat46-module.c`):

* **Unique per netns:** a second, different `wan` binding while one is
  active is refused with `-EBUSY` (propagated to the `/proc` writer) instead
  of silently replacing the first; re-binding the same pair is idempotent.
* **No publish-after-unregister race:** endpoint validity
  (`dev_net`/`reg_state`/`ifindex`) is re-validated **under** the bind lock
  immediately before publication, closing the window where the underlay
  could enter unregister between lookup and publish; the netdevice
  notifier (unregister) then either finds no binding or removes the one
  just published — never a dangling pointer.
* **Rename:** `NETDEV_CHANGENAME` updates the stored underlay/nat46dev
  names in the binding, so a rename does not wedge the binding in `-EBUSY`
  until `nowan` (a torn name read in the RCU hook is at worst one packet
  falling back to the stock path).
* **Anti-reuse:** the binding snapshots name + ifindex + device pointer;
  recreating the underlay under the same name with a different ifindex
  simply stops matching (fail-closed fallback), it is never silently
  re-pointed at the new device.
* **Status and errors are observable:** `/proc/net/nat46/control` prints
  `# fastpath wan <MAPDEV> <UNDERLAY>` while bound and `# fastpath none`
  otherwise (this is what `scripts/check-snapshot.sh` asserts). Failed
  `wan`/`nowan`/`remove` writes return a real error to the writer
  (`write(2)` fails, hotplug scripts exit non-zero) instead of silently
  doing nothing; `nowan` on an already-removed nat46 device is a
  successful no-op (teardown path), while a missing argument stays an
  error. `nf_defrag_ipv6_enable()`
is taken lazily at first bind and released at unbind (refcounted
per netns upstream, so it does not disturb an IPv6 conntrack that
already enabled defrag). The IPv6 route to the MAP prefix stays in
place: all fallback traffic still needs it. [`scripts/20-nat46-singlepass`](../scripts/20-nat46-singlepass)
is the hotplug that binds on `wan6_4` ifup and unbinds on ifdown
(idempotent rebind). It is a no-op (exit 0, logged warning) only when the
control file is missing; if the MAP device (or the underlay) does not appear
within ~5 s on an up event it logs ERROR and exits 1 without binding.

If the underlay is recreated with a new ifindex the binding stops
matching and traffic falls back to the stock path until rebound; that
is a deliberate fail-safe. It is no longer silent in the branch kernel:
the binding is dropped by the unregister notifier at deletion time, so
`/proc` shows `# fastpath none` and a fresh `wan` bind is required
(which `scripts/20-nat46-singlepass` performs on ifup).

## Strict scope and fallback

The fastpath handles a packet only if **all** pre-checks pass
(read-only, before any mutation): input device is the bound underlay
(by ifindex), `ETH_P_IPV6`, host unicast, not shared/cloned, no
`skb->next`, no GSO, no fraglist, no VLAN tag still present, no
encapsulation/remcsum/nested-checksum state, no dst already attached,
valid IPv6 header, `nexthdr` is plain TCP or UDP, neither address
multicast or link-local, **destination is not a local IPv6 address of
this netns** (branch fix: `ipv6_chk_addr()` — MAP-domain/ULA/gateway
addresses owned by the box are never stolen, translated or reinjected
as IPv4; they fall back to stock IPv6 local delivery), L4 header linear,
and both addresses translate under this instance's rules
(`pairs_xlate_v6_to_v4_outer`: destination via the local rule, source
via the remote rule).

Everything else returns `NF_ACCEPT` with the skb semantically
untouched (possible `pskb_may_pull()` linearisation aside) and takes
the byte-identical stock path (IPv6 route → MAP xmit → P3
translation):

| Case | Why it falls back |
|---|---|
| ICMPv6 (errors with inner packet, echo) | Inner-packet fixup/PTB logic stays in the slowpath only |
| Fragments | Reassemblable fragments are handled after defrag as today; residual/non-first fragments keep the per-fragment xmit translation. The pre-existing fragment limitation (see README) is unchanged |
| GSO/GRO superpackets, fraglists | Left to the GSO passthrough/segmentation fallback in xmit; translating a superpacket in the hook would break IPv4 conntrack assumptions |
| Outside the MAP domain, native IPv6, router-local destinations | MAP-domain match is the definition of the handled set; local destinations are additionally excluded explicitly (`ipv6_chk_addr()`, branch fix) so a MAP-domain-looking local address is never taken by the hook |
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
* **Exported symbols**: verified in the 6.12.112 SDK `Module.symvers` (historical r9 build;
  for the current r10 on 6.12.122, all 71 undefined symbols matched `Module.symvers` with
  identical CRCs — see `docs/BUILD.md`)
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
  and the IPv4 Tailscale chains. Skipped are the IPv6 chains between
  the hook and translation — conntrack, mangle, FORWARD, POSTROUTING —
  which on the audited ruleset had no effect on MAP-domain traffic
  (empty raw/mangle PREROUTING, IPv6 dstnat containing only
  `nfproto ipv4` rules, IPv6 conntrack entries that translation
  discarded anyway); raw IPv6 PREROUTING still applies. Caveat: this
  is a snapshot of one ruleset — a future IPv6 rule matching
  MAP-domain traffic must be re-audited before binding, and `nowan`
  remains the kill switch.

## Build and staged validation (historical r5 build, 25.12.6 SDK)

Built in the OpenWrt 25.12.6 SDK (`mediatek/filogic`), `EXIT=0`, zero
warnings on the nat46 sources (for the current 25.12.7 / r10 build and hashes,
see `docs/BUILD.md`, first section):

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
* **Branch fixes — live coverage (2026-12-22) and remaining gaps:** on hardware as r9
  (25.12.6 / 6.12.112, historical) the paths actually exercised were: permanent install,
  netifd `config`/`insert`, the `/proc` `# fastpath …` status line and error propagation
  (wrong-underlay `wan` rc 1 preserving the binding, unknown command rc 1, removing a
  non-existent device rc 1 without crash, idempotent `nowan` rc 0), ping/HTTPS
  download and the paired benchmark; as r10 (25.12.7 / 6.12.122, current, same sources)
  the staged RAM load + ~24 min real-traffic soak (PIA/WireGuard), `apk add --no-network`, reboot,
  `# fastpath wan map-wan6_4 eth1.101`, final checks and the absolute benchmark.
  **Not** verified on hardware (still listed as
  to-verify in ROBUSTNESS-TODO): the local-destination exclusion, `-EBUSY` on a
  second binding, and rename handling. Also still open: external port-forward,
  long soak, RPS, ICMPv6 errors, fragments, IPv6-on-LAN, DNAT/MAC/DNS end-to-end.
  Known residual edges: the theoretical netns-move of the underlay
  (`dev_change_net_namespace` leaves a stale but safe binding until `nowan`) and a
  benign torn-name read on rename (KCSAN would flag the in-place name update).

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
comes from the GSO fastpath, and P6 requires P5. The historical
single-flow −13 % P5 figure at the top of the r5 battery section in
BENCHMARKS.md is superseded by this paired result. Earlier
block-ordered comparisons (CLI: 12.93 / 12.43 / 11.61; 4 streams:
11.40 / 11.13 / 10.67) are not evidence: in both the last block won
regardless of the variant, because of a monotonic time trend. Only
the paired design is used.

Decision (historical, at the time): adopted in that build series; the currently installed
build is **r10 on OpenWrt 25.12.7 / kernel 6.12.122 (2026-12-22)**, built from the same
module sources as r9 (see the branch-status note at the top and `docs/BUILD.md`). The GSO-specific robustness
cases (aggregates under bind/unbind, ECN, DNAT, RPS, MSS boundary)
are in [ROBUSTNESS-TODO.md](ROBUSTNESS-TODO.md).
