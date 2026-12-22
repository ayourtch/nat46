# Upstream sync — 2026-12-13 (updated for the robustness branch)

> **Current state (2026-12-22):** the r10 build
> (`kmod-nat46-6.12.122.2026.12.22~9cf26317-r10`) is **installed permanently and validated on
> hardware** (GL-MT6000, OpenWrt 25.12.7, kernel 6.12.122): staged RAM load from `/tmp`,
> ~24 min real-traffic soak (PIA/WireGuard, download/HTTPS) with fastpath binding
> active, `apk add --no-network` + reboot,
> netifd `config`/`insert`, `/proc` `# fastpath …` line, absolute benchmark (parity with
> r9's paired benchmark) —
> no `BUG`/`WARNING`/`Oops`. The earlier r9 build (`~9cf26317-r9` on 25.12.6 / 6.12.112,
> details below) is historical and uses the **same module sources**. The tree carries the
> `fix/nat46-robustness` commits `22a3d4e` (review fixes), `5f41cdc` (`/proc` parser) and
> `f73c375` (staged-test ping retry). Still open are the items in
> `docs/ROBUSTNESS-TODO.md` (local-destination exclusion, `-EBUSY`/rename, KVM/QEMU,
> external port-forward, long 30–60 min soak with bind/unbind, controlled RPS variation,
> ICMPv6 errors, fragments, IPv6-on-LAN, DNAT/MAC/DNS end-to-end) — not claimed done.

**Note 2026-12-22 (25.12.7 / 6.12.122 rebuild):** no upstream merge or source change —
the same merged tree (`14efd84` + merges + `fix/nat46-robustness`, snapshot `9cf26317`)
was simply rebuilt with the OpenWrt 25.12.7 SDK against kernel 6.12.122 (`PKG_RELEASE:=10`,
r10; `netns_immutable` already handled by the `#if` in `nat46-netdev.c`, 71/71 symbols with
identical CRCs). Artefacts/hashes: `docs/BUILD.md`; validation and benchmark:
`docs/BENCHMARKS.md` (6.94 ± 0.17 core-s/GB wire @ 965.41 ± 4.07 Mbps, parity with r9).

Merge of upstream/master into this fork, merge commit
`b750caab3a2d2d330917cf257ba5a2ae89c94ee2` (2026-12-13), followed by the
2026-12-14 sync below. Base before the first merge was `04923c5` (the OpenWrt
25.12.6 pin); base now is upstream/master
`14efd846c7821a394a563c6df4ce18ae984d1144`. The pre-merge series is kept
unchanged under `patches/04923c5/`; the merged delta over `14efd84` is
`patches/upstream-master/14efd84-perf.patch` (see `patches/README.md`).

## 2026-12-14 sync (bcbd3e3..14efd84)

Merge commit `51e27add941b61f7ea6a8bc4d8e8bd9b2fc7809e`. All three commits were
already implemented here in RCU form; the merge is comment-only against our
tree (upstream's refcount-based `get_nat46_instance{,_dev}()` was not
reintroduced, and `nat46-core.h` declares no dead prototypes):

| Commit | Subject (short) | Disposition |
|---|---|---|
| `1647445` | Serialize instance lookup with instance replacement | already present — `nat46_swap_instance()` reads/replaces under `ref_lock`, caller `synchronize_rcu()`s then releases; datapath via `nat46_get_instance_rcu()`, control via `nat46_get_instance_ref()` |
| `9d951fc` | Publish config/insert updates only after they parse | already present — copy-on-write in `nat46_insert()`/`nat46_configure()`, publish only on `ret == 0` |
| `14efd84` | Hold an instance reference while dumping the configuration | already present (RCU form) — `nat64_show_all_configs()` holds `rcu_read_lock()` for the whole dump; invalid/deleting instances skipped |

Build verified 2026-12-14 (SDK, kernel 6.12.112, `-Wall -Werror`): exit 0,
`vermagic: 6.12.112 SMP mod_unload aarch64`; `tests/*.py` pass. Since then the
robustness fixes were committed (`22a3d4e`, `5f41cdc`, `f73c375`) and the resulting
r9 build was installed and validated on hardware on 2026-12-22 (historical 25.12.6 /
6.12.112; superseded the same day by r10 on 25.12.7 / 6.12.122 — see the state note
at the top and `docs/BUILD.md` §3–§4 for the pin/MODE=local note).

Disposition of all 27 upstream commits (`04923c5..bcbd3e3`, chronological):

| Commit | Subject (short) | Disposition |
|---|---|---|
| `1aca482` | `ip_tos_ignore` covers traffic class and TOS | adapted — DS field both directions |
| `b983bab` | ICMPv6 parameter pointers | taken |
| `d5f8868` | test-harness (KVM) | taken |
| `adb2f72` | `pairs[]` flexible array (ubsan) | taken |
| `d54bfee` | workflow: install qemu | taken |
| `4020e96` | glue: spinlock instead of mutex | already present (P2: spinlock + RCU datapath) |
| `795210f` | `is_nat46` OOB guard (KASAN unload) | taken |
| `3383575` | `GFP_ATOMIC` in show-configs | already present (P2, unconditional) |
| `5f2ae71` | print outside spinlock | already present (P2) |
| `42d5da5` | `printk` → `pr_*` | adapted — incl. our fastpath prints; `nat46debug` macro unchanged |
| `9e08da8` | README: remove pre-merge instructions | N/A — our rewritten README kept |
| `0792119` | NULL check `get_nat46_instance` (packet path) | adapted — check on RCU lookup, before any deref |
| `8f66cc4` | deref before NULL check | adapted — check precedes first `nat46debug` |
| `daa43c1` | skb length checks before L4 access (v4) | already present (P3, plus `pskb_may_pull`) |
| `f1ee869` | skb length checks before L4 access (v6) | already present (P3, plus `pskb_may_pull`) |
| `cc00074` | remove unused variable | N/A — our `icmph` is used (checksum snapshot) |
| `47e678b` | ICMPv6 heap overflow fix | N/A — reverted upstream by `76e247f` |
| `76e247f` | revert of `47e678b` | N/A |
| `7314a17` | ICMPv6 heap overflow fix (final) | already present (P3, single check in `xlate_payload6_to4`) |
| `927d60f` | bounds checks in rule parser | taken |
| `f2bb2eb` | inner min-length check; `ipid = get_next_ip_id()` | adapted — check already present, `ipid` taken |
| `c187cf3` | `ccflags-y` for `-Wno-date-time` | taken |
| `cd36d3d` | include `<net/dsfield.h>` | taken |
| `5d81428` | size IPv4 header growth from actual IHL | adapted — signed delta in in-place path + `use_copy` fallback |
| `bff2c2a` | `netns_immutable` gating ≥ 6.12.114 | taken |
| `ea5d7bd` | IHL fix "take two" | adapted — `dev_kfree_skb_any` on expand failure |
| `bcbd3e3` | require `CAP_NET_ADMIN` for `/proc` writes | taken (covers `wan`/`nowan` too) |

## Fixes integrated by hand at the merge

Notable points where the merged tree differs from a plain cherry-pick:

* **Rule parser bounds** (`927d60f`): `v6_pref_len ≤ 128`, `v4_pref_len ≤ 32`,
  `ea_len ≤ 48`, `psid_offset ≤ 16`, all ≥ 0.
* **`CAP_NET_ADMIN`** (`bcbd3e3`): `ns_capable(net->user_ns, CAP_NET_ADMIN)` at the
  top of `nat46_proc_write()` — also gates our `wan`/`nowan` commands. Our scripts
  run as root, so no behaviour change expected there.
* **`is_nat46` OOB guard** (`795210f`): returns 0 for non-nat46 devices before
  touching `netdev_priv()` (fixes KASAN reads on devices with `sizeof_priv == 0`).
* **ICMPv6 parameter pointers** (`b983bab`): `*icmp6_pptr = htonl(new_pptr)` and
  `*pptr6 = htonl(6)`; ICMPv4 snapshot/fold now also folds these writes.
* **`ipid`** (`f2bb2eb`): inner IPv4 ID in `xlate_payload6_to4` now
  `get_next_ip_id()` instead of 0.
* **TOS/DS** (`1aca482`+`cd36d3d`): `<net/dsfield.h>` included;
  `ipv6_get_dsfield()` in `fill_v4hdr_from_v6hdr()`, `ipv4_get_dsfield()` for the
  traffic class in both v4→v6 paths. `ip_tos_ignore` now zeroes the DS field in
  both directions (previously v6→v4 always wrote TOS 0).

## Kernel version note

`netns_immutable` exists only from 6.12.114 (stable backport) / 6.15 (mainline).
The merged gating (`bff2c2a`) takes `netns_local` for `< 6.12.114` and
6.13–6.14, so on 6.12.112 (historical r9) the `netns_local` branch was compiled, while
on the current target kernel **6.12.122** (r10) the `netns_immutable` branch is compiled
— no ungated `netns_immutable` in either build.

## Build verification (historical r9 on 25.12.6 / 6.12.112, 2026-12-22)

SDK build (see `docs/BUILD.md`): exit 0, no warnings beyond the known
`STAGING_DIR` notice. The installed apk was built with `MODE=local` from the tree
of `5f41cdcc66bc0db3958ac146efb42176df250483` (snapshot stamper `9cf26317` in the
version string; `nat46/modules/*` byte-identical, the snapshot differs only by the
empty tracked `test-harness/test-data/captured/.keep`); `f73c375…` changes only the staged-test script.

| Artifact | Size | SHA256 |
|---|---|---|
| `nat46.ko` (stripped, r9, historical 25.12.6 install) | 65728 | `0cc76e02f09c519ec796e87b051392f5c4b1c7be4d48eb98d2ca38f71d0f6167` |
| `nat46.unstripped.ko` (r9) | 399896 | `17d6d62775f42e2ea971d68474799c78752dd01f1f141f832fcd05114de33d42` |
| `kmod-nat46-6.12.112.2026.12.22~9cf26317-r9.apk` | 25252 | `fb4d26db424f768d3ac8f386a20fa00d214154635033478115331f3cebeb1e75` |

`vermagic: 6.12.112 SMP mod_unload aarch64`, `depends: nf_defrag_ipv6`.
Status: **validated on hardware (2026-12-22)** — volatile loads from `/tmp` (when a
staged-test ping raced the fw4 reload, automatic rollback correctly restored the on-disk
module; a clean staged-test rerun with the `f73c375` retry fix is still to do), then
permanent `apk` install; netifd `config`/`insert` without
errors; `/proc/net/nat46/control` exposes `# fastpath wan map-wan6_4 eth1.101` /
`# fastpath none`; errors propagate (wrong-underlay `wan` and unknown command
return rc 1 preserving the binding, removing a non-existent device returns rc 1
with no crash, `nowan` is idempotent rc 0); ping 1.1.1.1 and HTTPS download OK;
no `BUG`/`WARNING`/`Oops`. Paired benchmark and SQM A/B: `docs/BENCHMARKS.md`.
Older single-observation install-time numbers were re-examined from preserved raw
samples and are declassified in `docs/BENCHMARKS.md` (a single short post-reboot
burst, not used as a headline; not reproduced by the 2026-12-22 paired runs).

Staged load on OpenWrt 25.12.6: `/sbin/insmod` is `kmodloader` and resolves modules **by name**
inside `/lib/modules/<version>/`, so `insmod /tmp/foo.ko` fails with `Failed to find foo`. To load
from tmpfs, put the file in `/tmp/modules/6.12.112/<name>.ko` and run
`LD_LIBRARY_PATH=/tmp insmod <name>` (kmodloader builds its search path from `LD_LIBRARY_PATH`);
delete the file afterwards — the module stays in RAM and the persistent file is untouched.

## Limits

* Verified (historical, pre-merge build, 2026-12-13 — not the current state): build +
  static checks + userspace models, a 20 min soak on the GL-MT6000 with repeated
  module swaps/binding cycles (0 warnings) and a paired A/B against the pre-merge
  build (parity). Current state is the r10 live validation noted at the top of this file
  (same sources, rebuilt for 25.12.7 / 6.12.122).
  The longer robustness suite
  (30-60 min soak, ICMPv6 error translation, fragments, external port-forward)
  is still open (`docs/ROBUSTNESS-TODO.md`).
* Behaviour deltas vs the pre-merge fork: non-zero inner IPv4 ID for ICMPv6
  errors, DS byte copied v6→v4 unless `ip_tos_ignore=1`, `/proc` writes need
  `CAP_NET_ADMIN`.
* **Robustness branch (`fix/nat46-robustness`, commits `22a3d4e`/`5f41cdc`/`f73c375`,
  installed as r9 and r10 and validated live 2026-12-22 for the paths exercised):** kernel fixes
  (IPv4 header linearisation, stale `CHECKSUM_COMPLETE` drop, `0 -> 0xffff`
  normalisation, stricter GSO eligibility, fastpath local-destination exclusion,
  binding re-validation/`-EBUSY`/rename handling, `/proc` error propagation and
  `# fastpath …` status, `remove` fix) plus script/harness/CI hardening
  (safe-default `rx-gro-list`, assertive `check-snapshot.sh`, kmodloader-aware
  `staged-test.sh` incl. the `f73c375` ping retry, `badcsum` KVM case). The live run
  covers install/netifd/`/proc`/error paths, ping/download and benchmarks; the
  remaining TODO items in `docs/ROBUSTNESS-TODO.md` are still open.
