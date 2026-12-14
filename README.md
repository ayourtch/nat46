# nat46 — CPU performance patches for OpenWrt 25.12.6 / MediaTek Filogic

A fork of [ayourtch/nat46](https://github.com/ayourtch/nat46) with a six-patch series that cuts
the CPU cost of the NAT46 (MAP-T) datapath on OpenWrt 25.12.6, kernel 6.12.112, MediaTek MT7986
(GL-MT6000). Based on upstream master `14efd84` (merged 2026-12-13 in `b750caa`,
re-synced 2026-12-14 in `51e27ad`; see [docs/UPSTREAM-SYNC.md](docs/UPSTREAM-SYNC.md)),
and built with the 25.12.6 Filogic SDK
against kernel 6.12.112. The pre-merge patch series against `04923c5` (the revision pinned by
the OpenWrt v25.12.6 `kmod-nat46` package) is kept unchanged under `patches/04923c5/`.
Nothing is installed automatically.

**Status (2026-12-13):** the merged build is validated end-to-end on a GL-MT6000. Volatile
load from tmpfs (20 min soak, 0 warnings), paired A/B against the previous build (6.63/6.76 vs
6.91/6.46 core-s/GB at ~978 Mbps: parity), then installed persistently as
`kmod-nat46-6.12.112.2026.12.13~b750caab-r8` and verified after reboot (5.57 core-s/GB at
974 Mbps in steady state with the v4 flowtable). Details:
[docs/UPSTREAM-SYNC.md](docs/UPSTREAM-SYNC.md).

## Why

Native IPv6 forwarding is cheap on this SoC because the PPE offloads it; IPv4 through NAT46 is
pure software and costs ~19 core-s/GB at stock. Per packet the stock datapath pays a copy +
`pskb_expand_head()`, a full-payload checksum, two mutexes, and avoidable work at `debug == 0`.

## Patch series

| # | Patch | Change |
|---|---|---|
| P1 | `001` | Incremental L4 checksum for v4→v6 (no payload sum). |
| P2 | `002` | RCU instance lookup instead of two mutexes per packet. |
| P3 | `003` | In-place translation (no copy) when the skb is not shared/cloned. |
| P4 | `004` | GSO passthrough: translate one TCP superpacket, not every segment. |
| P5 | `006` | Single-pass download: translate plain TCP/UDP in an IPv6 PRE_ROUTING hook and reinject. |
| P6 | `007` | Single-pass GSO: the same hook also translates classic-GRO TCP aggregates. Requires P5. |

P5 alone shows **no measurable gain at line rate**; P6 is the patch that pays, and it builds on
P5's hook. Fragments, ICMPv6, ineligible GSO and all upload keep the stock/P4 paths.

## Results

Core-seconds per GB, lower is better. Absolute values depend on the traffic pattern; core-s/GB is
the robust signal, Mbps is not.

| Configuration | core-s/GB | Note |
|---|---|---|
| Stock (verified) | 18.7 ± 1.5 | single flow, ~407 Mbps |
| P1+P2+P3 | 15.4 ± 0.7 | single flow, ~720 Mbps |
| + P4 (GSO) | 10.3 ± 0.9 | single flow, ~690–770 Mbps |
| + P6 fastpath, at line rate | **8.76 vs 9.33 off** | paired A/B, 8 streams, ~960 Mbps, 12 pairs: **−6.1 %** (95 % CI ±0.26, t = −4.8) |
| P5 only, same test | 9.28 vs 9.17 | +1.2 %, not significant |

The −6.1 % is the only effect that survives a paired A/B; earlier block-ordered runs (and the
first battery's −13 % for P5) were confounded by a monotonic time trend. Method, raw data and
caveats: [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and
[docs/SINGLE-PASS.md](docs/SINGLE-PASS.md).

## Requirements and install

* `rx-gro-list off` on the WAN device — P4/P6 prerequisite, persisted by
  [`scripts/10-nat46-gro-fraglist`](scripts/10-nat46-gro-fraglist).
* Runtime binding for the fastpath — [`scripts/20-nat46-singlepass`](scripts/20-nat46-singlepass)
  binds `wan map-wan6_4 <underlay>` on ifup and unbinds on ifdown.
* Build: 25.12.6 SDK; preferred is pinning this fork in the package Makefile
  (`PKG_SOURCE_VERSION:=51e27ad…`, `PKG_MIRROR_HASH:=skip`, `PKG_RELEASE:=9`; the installed
  router artifact is still `-r8`/`b750caa`, a `-r9` rebuild is not done yet), or applying
  `patches/upstream-master/14efd84-perf.patch` to upstream `14efd84`. `PKG_RELEASE` must be
  set before the `KernelPackage` eval ([docs/BUILD.md](docs/BUILD.md), [patches/README.md](patches/README.md)).
* Promote only after a staged test; keep the previous apk for rollback
  ([docs/RUNBOOK.md](docs/RUNBOOK.md)).

## Known limits

* The fastpath is download-only; upload is not accelerated (it must translate after SNAT).
* P6 handles plain TCP/UDP and classic-GRO TCP aggregates; ICMPv6, fragments, fraglist and
  ineligible GSO keep the stock/P4 path.
* Fragmented ICMPv4 was already broken on stock; not a regression.
* P1 updates the L4 checksum incrementally and therefore assumes the incoming
  checksum is valid; upstream recomputes it. Upstream's KVM harness injects a
  TCP checksum that is deliberately 6 too high and compares the translated
  packet byte-for-byte, so that one field differs by design (22663 expected vs
  22669 with the incremental path). Real forwarded traffic carries a valid
  checksum, and the userspace model in `tests/csum_model.py` validates the
  incremental math against a full recompute.
* The robustness suite (external port-forward, 30–60 min soak with bind/unbind, RPS, ICMPv6
  errors, fragments, DNAT/MAC/DNS end-to-end) is still open:
  [docs/ROBUSTNESS-TODO.md](docs/ROBUSTNESS-TODO.md).
* Binaries are not committed; hashes are documented in [docs/BUILD.md](docs/BUILD.md).

## Staying in sync with upstream

`scripts/upstream-status.sh` fetches upstream and prints what is new, which
files both sides touched and whether a trial merge is clean or conflicting.
The fork also runs `.github/workflows/upstream-sync.yml` daily (on its `master`
branch, where scheduled workflows execute): it reports the same analysis in a
rolling issue and, when the trial merge is clean, publishes a
`sync/upstream-<sha>` branch for review. Conflicting syncs stay manual: merge
in a worktree, rebuild with the 25.12.6 SDK, re-run `tests/`, update
`docs/UPSTREAM-SYNC.md` and `patches/upstream-master/`.

## Layout

```
patches/   04923c5/ (001-004, 006, 007 vs the OpenWrt pin) + upstream-master/ (consolidated vs 14efd84)
scripts/   staged test, hotplug helpers, paired benchmark (bench-paired.sh)
docs/      BUILD, RUNBOOK, BENCHMARKS, GSO-NOTES, SINGLE-PASS, ROBUSTNESS-TODO, UPSTREAM-SYNC
nat46/     upstream source + the optimisation commits
tests/     userspace checksum / in-place / GSO models
```

## License

GPL-2.0, inherited from upstream (see the SPDX headers in `nat46/modules/*.c`).
