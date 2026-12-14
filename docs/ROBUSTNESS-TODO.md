# Robustness TODO — single-pass fastpath (patch 006 / P5)

Open robustness tests for the single-pass download fastpath. None of
the items below has been run yet; they are listed here so that the
staged validation reported in [SINGLE-PASS.md](SINGLE-PASS.md) (clean
bind/unbind, traffic/DNS/DF-ping, ICMP time-exceeded traceroute,
upload fallback, 12 bind/unbind cycles under parallel downloads,
DHCPv6 restore, boot-time hotplug binding) is not mistaken for full
robustness coverage. Status for every item is **to do**.

Update 2026-12-13: the branch now includes upstream master `bcbd3e3` (merge
`b750caa`: parser bounds, `is_nat46` OOB guard, ICMPv6 minimum-length checks,
`CAP_NET_ADMIN` on `/proc` writes). On a GL-MT6000 the merged module ran a
20 min soak with repeated module swaps and binding cycles at line rate with
0 warnings; items 2 (30-60 min soak), 4 (ICMPv6 errors) and 5 (fragments) are
still open, so the table below stands unchanged.

General rule for all items: run with the binding active
(`wan map-wan6_4 eth1.101` via `/proc/net/nat46/control` or the
`scripts/20-nat46-singlepass` hotplug), watch `dmesg`/`logread` for
`WARNING`/`BUG`/`Oops`, and repeat the failing case with the binding
removed (`nowan map-wan6_4`) as the control. Any divergence between
bound and unbound behaviour that is not listed as an intentional
fallback in [SINGLE-PASS.md](SINGLE-PASS.md) is a failure.

| # | Test | Objective | Pass criterion | Status |
|---|---|---|---|---|
| 1 | Inbound port-forward from an external source | Prove that IPv4 DNAT/port-forwards still work end-to-end with the fastpath translating before the IPv4 PREROUTING/DNAT giro: from an external host, open new connections to the forwarded WAN ports 80, 443, 8443 and 51820 (TCP where applicable, UDP for 51820) and check each reaches its LAN service | Each forwarded port completes a real session from the external source (service banner/data exchanged, connection logged on the LAN host); no `WARNING`/`Oops` in `dmesg`; same result is *not* required to differ from the unbound control | To do |
| 2 | Soak, 30–60 min, mixed traffic with periodic bind/unbind | Long-duration stability of the hook, binding lifetime (RCU publication, unbind on destroy) and reinjection under realistic mixed load | 30–60 min of mixed TCP/UDP/ICMP traffic with repeated `wan`/`nowan` cycles and no kernel warning/oops, no interface wedging, no growing drop/error counters attributable to the hook; traffic returns to normal immediately after each unbind | To do |
| 3 | Operation with RPS active (`rps_cpus != 0`) | The validated deployment ran with `rps_cpus = 0` (synchronous reinjection). With RPS enabled `netif_receive_skb()` may queue to the backlog on another CPU; verify that path (skb pointing at the MAP device with no extra device hold) and bind/unbind under traffic | With RPS masks set on the underlay queues: traffic and the item-2 bind/unbind-under-traffic cycles stay clean — no use-after-free, oops or lost traffic in `dmesg`/`nstat`; unbinding under load does not wedge the device | To do |
| 4 | ICMPv6 errors carrying an inner packet | Verify ICMPv6 error translation (e.g. Packet Too Big / time exceeded quoting a MAP-domain packet) stays entirely on the fallback and is translated correctly there | An ICMPv6 error generated for MAP-domain traffic is delivered with a correctly translated inner packet (spot-check addresses/checksums and, for PTB, the PMTU value); no corruption, no `WARNING`/`Oops`; traceroute-style probing keeps working | To do |
| 5 | Fragment verification (IPv4 and IPv6) | Characterise fragment behaviour with the fastpath: reassemblable IPv6 fragments arrive post-defrag and may be handled; residual fragments fall back per-fragment. Fragmented ICMP was already broken on stock (see README) — this item verifies *no change*, it does not require fixing fragments | Fragmented traffic behaves identically bound vs unbound and identically to stock; any failure mode found is the documented pre-existing one, not a new fastpath regression; no corruption or oops | To do |
| 6 | End-to-end DNAT/port-forward and MAC/DNS block validation | Regression-check the fw4 semantics the fastpath must preserve: DNAT port-forwards (IPv4 giro after reinjection), per-MAC LAN blocks (upload-side FORWARD, untouched by this download-only patch) and DNS anti-bypass rules | Forwarded services reachable as in item 1; a blocked-MAC host cannot reach the Internet in either direction; a LAN client querying an external/DoT resolver is redirected or blocked exactly as without the binding; router native IPv6 services unaffected | To do |
| 7 | Test with IPv6 re-enabled on the LAN (if applicable) | Confirm native IPv6 on the LAN is untouched by the hook (out-of-MAP-domain traffic must fall back) when LAN IPv6 is turned on | LAN IPv6 clients get working native IPv6 (addressing/DHCPv6-PD/RA as configured) with the binding active; MAP-domain IPv4 download still works; no `WARNING`/`Oops` | To do |

Notes:

* Item 1 covers only the WAN-side DNAT path; item 6 is the broader
  firewall regression (blocks and DNS policy) on both directions.
* Item 3 is the one case where a future configuration change (enabling
  RPS) moves reinjection to a different CPU; until it is run, RPS
  should stay off on the bound underlay.
* Item 5's pass criterion is deliberately "identical to stock": the
  fragment limitation predates this patch series.
* The upstream robustness fixes (rule-parser bounds `927d60f`, ICMPv6
  heap-overflow checks `7314a17`/`f2bb2eb`, `CAP_NET_ADMIN` on `/proc`
  writes `bcbd3e3`, `is_nat46` OOB guard `795210f`) are now in this
  branch (merge `b750caa`, `docs/UPSTREAM-SYNC.md`). Still to redo on
  hardware with the merged build: the 20–30 min soak with bind/unbind
  (item 2) and the ICMPv6-error test (item 4).

## Patch 007 (GSO aggregates) — adopted, tests pending

Patch 007 extends the single-pass hook to classic-GRO TCP superpackets.
It was staged-tested (load from `/tmp`, WAN up, CE route, ping, 0
warnings, path confirmed by the rate-limited `fastpath GSO TCPv6`
debug line) and measured against the same build with the binding
toggled: no delta outside the WAN noise (see `SINGLE-PASS.md`).
It is **installed** as `kmod-nat46 r6` (paired A/B at line rate:
8.76 vs 9.33 core-s/GB, -6.1 %, t=-4.8). Its robustness cases must be
added to the list above before the build is declared official: GSO
aggregates under bind/unbind, GSO with ECN, GSO through
DNAT/port-forward, GSO at the MSS boundary and GSO with RPS enabled.
