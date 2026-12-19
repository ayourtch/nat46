# Upstream sync — 2026-12-13 (updated for the robustness branch)

> **Current state:** `-r8` (`b750caa`, 2026-12-13) is the newest build **validated on
> hardware and installed**. HEAD (`f0cb461`) is equivalent to `b750caa` for `nat46/`
> (the 2026-12-14 sync in `51e27ad` is comment-only there), so that merge needs no
> separate hardware load. The worktree branch `fix/nat46-robustness` carries
> uncommitted robustness fixes with local/SDK-level evidence only — **no `-r9`
> package has been built**, nothing from the branch has been loaded on hardware, and
> its fixes must go through §"Build verification" + the staged test before any claim
> beyond "tested locally" (see `docs/ROBUSTNESS-TODO.md`).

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
`vermagic: 6.12.112 SMP mod_unload aarch64`; `tests/*.py` pass. **The artifact
installed on the router remains `-r8` (merge `b750caa`, validated on hardware
2026-12-13).** This merge itself has not been loaded on hardware *as a separate
artefact*, but it is comment-only for `nat46/` against `b750caa` (see the state
note at the top), so functionally `-r8` covers it; a `-r9` rebuild would only be
needed to ship the robustness-branch fixes (see `docs/BUILD.md` §3).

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
6.13–6.14, so on the target kernel **6.12.112** the `netns_local` branch is
compiled — no ungated `netns_immutable` in the build.

## Build verification (2026-12-13)

SDK build of the merge (see `docs/BUILD.md`): exit 0, no warnings beyond the
known `STAGING_DIR` notice.

| Artifact | Size | SHA256 |
|---|---|---|
| `nat46.ko` | 59864 | `6559f324fc8b38cca25873419e0ad6fab98bee6c2c0fb99625a1ef675fa58195` |
| `kmod-nat46-6.12.112.2026.12.13~b750caab-r8.apk` | 23211 | `c5da987d0d3070b974a78d70d2c8bef7e125f92dcf5cd879ddf66261f986e9a9` |

`vermagic: 6.12.112 SMP mod_unload aarch64`, `depends: nf_defrag_ipv6`.
Status: **validated on hardware (2026-12-13)** — volatile load from tmpfs followed by a 20 min
soak (0 warnings), a module-swap A/B against the pre-merge `r6` build on the same session
reported as parity, then installed persistently as `-r8` and verified after reboot
(`wan6_4` up, CE route, fastpath rebind at 21.9 s, 0 warnings). The single-number values
reported at install (5.57 core-s/GB at 974 Mbps; 6.63/6.76 vs 6.91/6.46 at ~978 Mbps) had
no n/CI/method/raw data in this repo and are **declassified to anecdotal observations** in
`docs/BENCHMARKS.md` — they are not evidence and support no "~19 → 5.57" headline.

Staged load on OpenWrt 25.12.6: `/sbin/insmod` is `kmodloader` and resolves modules **by name**
inside `/lib/modules/<version>/`, so `insmod /tmp/foo.ko` fails with `Failed to find foo`. To load
from tmpfs, put the file in `/tmp/modules/6.12.112/<name>.ko` and run
`LD_LIBRARY_PATH=/tmp insmod <name>` (kmodloader builds its search path from `LD_LIBRARY_PATH`);
delete the file afterwards — the module stays in RAM and the persistent file is untouched.

## Limits

* Verified so far: build + static checks + userspace models, a 20 min soak on
  the GL-MT6000 with repeated module swaps/binding cycles (0 warnings) and a
  paired A/B against the pre-merge build (parity). The longer robustness suite
  (30-60 min soak, ICMPv6 error translation, fragments, external port-forward)
  is still open (`docs/ROBUSTNESS-TODO.md`).
* Behaviour deltas vs the pre-merge fork: non-zero inner IPv4 ID for ICMPv6
  errors, DS byte copied v6→v4 unless `ip_tos_ignore=1`, `/proc` writes need
  `CAP_NET_ADMIN`.
* **Robustness branch (`fix/nat46-robustness`, uncommitted, not on hardware):**
  kernel fixes (IPv4 header linearisation, stale `CHECKSUM_COMPLETE` drop,
  `0 → 0xffff` normalisation, stricter GSO eligibility, fastpath local-destination
  exclusion, binding re-validation/`-EBUSY`/rename handling, `/proc` error
  propagation and `# fastpath …` status, `remove` fix) plus script/harness/CI
  hardening (safe-default `rx-gro-list`, assertive `check-snapshot.sh`,
  kmodloader-aware `staged-test.sh`, `badcsum` KVM case). Evidence so far is
  local/SDK only; hardware validation is still owed (see
  `docs/ROBUSTNESS-TODO.md`).
