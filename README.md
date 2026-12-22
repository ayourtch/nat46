# nat46 — CPU performance patches for OpenWrt 25.12.6 / MediaTek Filogic

A fork of [ayourtch/nat46](https://github.com/ayourtch/nat46) with a six-patch series that cuts
the CPU cost of the NAT46 (MAP-T) datapath on OpenWrt 25.12.6, kernel 6.12.112, MediaTek MT7986
(GL-MT6000). Based on upstream master `14efd84` (merged 2026-12-13 in `b750caa`,
re-synced 2026-12-14 in `51e27ad`; see [docs/UPSTREAM-SYNC.md](docs/UPSTREAM-SYNC.md)),
and built with the 25.12.6 Filogic SDK
against kernel 6.12.112. The pre-merge patch series against `04923c5` (the revision pinned by
the OpenWrt v25.12.6 `kmod-nat46` package) is kept unchanged under `patches/04923c5/`.
Nothing is installed automatically.

**Status:** the current build, `kmod-nat46-6.12.112.2026.12.22~9cf26317-r9`, was installed
permanently and validated on a GL-MT6000 on **2026-12-22** (see *Results* and
[docs/ROBUSTNESS-TODO.md](docs/ROBUSTNESS-TODO.md)): volatile loads from `/tmp` (when a
staged-test ping raced the fw4 reload, automatic rollback correctly restored the on-disk
module; a clean staged-test rerun with the `f73c375` retry fix is still to do), then
permanent `apk` install; netifd `config`/`insert` without errors; ping and
HTTPS download OK; no `BUG`/`WARNING`/`Oops`. The branch `fix/nat46-robustness` carries the
robustness fixes in commits `22a3d4e` (review fixes), `5f41cdc` (`/proc` parser) and
`f73c375` (staged-test ping retry). Not yet done: KVM/QEMU harness (no `/dev/kvm` on the
build host), external port-forward, long soak with bind/unbind, RPS variation, ICMPv6
errors, fragments, IPv6-on-LAN and DNAT/MAC/DNS end-to-end (see
[docs/ROBUSTNESS-TODO.md](docs/ROBUSTNESS-TODO.md)). Old single-observation install-time
figures are withdrawn/declassified as anecdotal in
[docs/BENCHMARKS.md](docs/BENCHMARKS.md). Details:
[docs/UPSTREAM-SYNC.md](docs/UPSTREAM-SYNC.md) and [docs/BUILD.md](docs/BUILD.md).

## Why

Native IPv6 forwarding is cheap on this SoC because the PPE offloads it; IPv4 through NAT46 is
pure software and cost 18.7 ± 1.5 core-s/GB at verified stock in the single-flow runs below. Per packet the stock datapath pays a copy +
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
the robust signal, Mbps is not. **Basis differs by row and is not interchangeable:** the
single-flow rows are plausibly payload-based (bytes transferred by `curl`; the original
script/raw samples are outside this repo, so this cannot be verified from the repo), while
the paired P5+P6 row is wire-based (`eth1` RX bytes, headers included). See
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Configuration | core-s/GB | Note |
|---|---|---|
| Stock (verified) | 18.7 ± 1.5 | single flow, ~407 Mbps (plausibly payload-based) |
| + P1–P4 (GSO v2) | 10.3 ± 0.9 | single flow, ~690–770 Mbps: **≈ −45 % vs stock** (plausibly payload-based) |
| + P5+P6 fastpath, at line rate | **8.76 vs 9.33 off** | paired A/B, 8 streams, ~960 Mbps in selected windows, 12 pairs: **−6.1 %** (95 % CI ±0.26, t = −4.8) — **wire-based** |
| Current build (2026-12-22), fastpath ON vs OFF, SQM ON | **6.82 vs 7.54** | paired download, 8 HTTPS streams to Ookla `…/download?size=2000000000`, 12 s/run, warmup discarded, windows >500 Mbps wire, n=8 pairs: **−0.72 ± 0.33 core-s/GB (95 % CI), −9.5 %**; wire ~965/968 Mbps, payload measured separately from curl ~886/888 Mbps — **core-s/GB wire-based**; combined with the previous same-datapath build n=14: 6.88 vs 7.71, −0.82 ± 0.20 (−10.7 %) |
| P5 only, same test | 9.28 vs 9.17 | +1.2 %, not significant (wire-based) |

The 2026-12-22 paired result above (−9.5 % final artefact, SQM ON; −10.7 % combined n=14)
confirms the fastpath effect on the current build. SQM (cake on `eth1`) itself costs
+0.30 ± 0.22 core-s/GB (+4.5 %, fastpath ON, n=12 pairs); with SQM OFF the fastpath paired A/B
(n=4) reads 6.29 vs 7.59 (−17.2 %). The historical single-flow −13 % for P5 alone is **not
confirmed** by paired tests and must not be used as a headline. See
[docs/BENCHMARKS.md](docs/BENCHMARKS.md) for method, caveats and the declassified old
single-observation headline (5.57, now withdrawn as a baseline: a 2026-12-22 re-examination found it
real but a single post-reboot burst of 9 windows — see docs/BENCHMARKS.md). Earlier block-ordered runs were confounded by a monotonic time
trend. Method, caveats and the declassified install-time observations:
[docs/BENCHMARKS.md](docs/BENCHMARKS.md) and [docs/SINGLE-PASS.md](docs/SINGLE-PASS.md).
Raw samples are outside this repo and are not recomputed by CI.

## Requirements and install

* `rx-gro-list off` on the chosen RX device(s) — P4/P6 prerequisite, persisted by
  [`scripts/10-nat46-gro-fraglist`](scripts/10-nat46-gro-fraglist). There is **no blanket
  default**: configure `DEVS=...` in `/etc/nat46-gro-fraglist.conf` (or `NAT46_GRO_DEVS`);
  without configuration only the hotplug event's `DEVICE` is touched, and with neither it
  refuses (exit 2) instead of sweeping WAN+LAN+AP.
* Runtime binding for the fastpath — [`scripts/20-nat46-singlepass`](scripts/20-nat46-singlepass)
  binds `wan map-wan6_4 <underlay>` on ifup and unbinds on ifdown. Configurable via
  `/etc/nat46-singlepass.conf` (`MAPDEV`/`UNDERLAY`/`MAP_IF`/`NAT46_CTRL`; environment wins
  over the file). Binding state is visible in `/proc/net/nat46/control` as
  `# fastpath wan <MAPDEV> <UNDERLAY>` / `# fastpath none` (branch kernel), and
  [`scripts/check-snapshot.sh`](scripts/check-snapshot.sh) asserts it (non-zero exit on
  failure; `SKIP_BINDING=1` only on kernels without that line — the current r9 module prints
  it, and `scripts/check-snapshot.sh` PASSed on the router with the 2026-12-22 live install).
* Build: 25.12.6 SDK; preferred is pinning this fork in the **OpenWrt SDK package Makefile**
  (`$SDK/package/kernel/nat46/Makefile`, not `nat46/Makefile` in this repo, which is the
  upstream package Makefile) or `scripts/build-patched.sh` (`MODE=fork|local|legacy`; see
  [docs/BUILD.md](docs/BUILD.md)). `PKG_RELEASE` must be set before the `KernelPackage` eval.
  Recommended pin: `PKG_SOURCE_VERSION:=f73c375e453695f63801b775c10610acd5db790a` (or branch
  HEAD), `PKG_RELEASE:=9`. Honest note: the apk installed on 2026-12-22 was built with
  `MODE=local` from the tree of commit `5f41cdcc66bc0db3958ac146efb42176df250483`; the local
  snapshot commit `9cf26317` in its version string has the same module sources (inner stamper; the `nat46/modules/*` sources are byte-identical (the snapshot differs only by the empty tracked file `test-harness/test-data/captured/.keep`, absent in the snapshot)), and
  `f73c375` adds only the staged-test ping-retry script fix (no module change); later
  docs-only commits do not change the code. The consolidated
  `patches/upstream-master/14efd84-perf.patch` predates the robustness branch.
* Promote only after a staged test (`scripts/staged-test.sh`, kmodloader-aware); keep the
  previous apk for rollback ([docs/RUNBOOK.md](docs/RUNBOOK.md)).

## Known limits

* The fastpath is download-only; upload is not accelerated (it must translate after SNAT).
* **Fastpath netfilter scope (explicit):** handled MAP download traffic enters at IPv6
  PRE_ROUTING priority −250, i.e. after defrag (−400) and raw (−300) but **before** IPv6
  conntrack (−200). It therefore skips IPv6 conntrack, mangle, FORWARD and POSTROUTING
  entirely; after reinjection it does traverse the IPv4 giro (PREROUTING conntrack/DNAT,
  FORWARD, POSTROUTING) as IPv4 on `map-wan6_4`. Only raw IPv6 PREROUTING still applies to
  handled traffic. Any future IPv6 rule matching MAP-domain traffic must be re-audited.
  Destinations that are local IPv6 addresses of the box are excluded from the fastpath
  (branch fix: `ipv6_chk_addr()` check) and take the stock IPv6 path.
* The P5+P6 fastpath handles plain TCP/UDP (P5, patch 006) and, per P6 (patch 007),
  classic-GRO TCP aggregates; ICMPv6, fragments, fraglist and ineligible GSO keep the
  stock/P4 path.
* Fragmented ICMPv4 was already broken on stock; not a regression.
* P1 updates the L4 checksum incrementally and therefore **assumes the incoming checksum
  is valid; it preserves any error in it** (upstream recomputes). The KVM harness now covers
  both cases explicitly: `basic` uses a valid checksum (60784 → 22663 full/incremental
  agree) and the separate `badcsum` case uses the deliberately +6-invalid checksum
  (60790 → 22669 preserved; a full recompute would give 22663, which P1 by design does not
  produce). Real forwarded traffic carries a valid checksum, and `tests/csum_model.py`
  validates the incremental math against a full recompute.
* The `fix/nat46-robustness` fixes were validated live on 2026-12-22 for the paths actually
  exercised (volatile swap with rollback, permanent install, netifd `config`/`insert`,
  `/proc` status line, error propagation for wrong-underlay `wan` / unknown command /
  removing a non-existent device / idempotent `nowan`, ping, HTTPS download, paired
  benchmark, SQM A/B). Still open and **not** claimed: KVM/QEMU, external port-forward,
  long soak with bind/unbind, RPS variation, ICMPv6 errors, fragments, IPv6-on-LAN,
  DNAT/MAC/DNS end-to-end — see [docs/ROBUSTNESS-TODO.md](docs/ROBUSTNESS-TODO.md).
* Binaries are not committed; hashes are documented in [docs/BUILD.md](docs/BUILD.md).
* The historical reviewer panel in [docs/BLIND-PANEL.md](docs/BLIND-PANEL.md) is design
  history only — **not evidence** for any measured or validated claim (see its header).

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
docs/      BUILD, RUNBOOK, BENCHMARKS, GSO-NOTES, SINGLE-PASS, ROBUSTNESS-TODO, UPSTREAM-SYNC,
           BLIND-PANEL (historical reviewer panel — not evidence; linked from Known limits above)
nat46/     upstream source + the optimisation commits
tests/     userspace checksum / in-place / GSO models
test-harness/  KVM packet harness (see test-harness/README.md)
container/ Dockerfile for the SDK build container (see docs/BUILD.md §2)
```

## License

GPL-2.0, inherited from upstream (see the SPDX headers in `nat46/modules/*.c`).
