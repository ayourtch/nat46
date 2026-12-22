# Patches — two bases

This fork's performance work exists against two upstream bases. Nothing is lost:
the older series is kept verbatim, and the current state is also available as a
single consolidated patch.

| Directory | Base | Contents | When to use |
|---|---|---|---|
| `04923c5/` | `04923c51039e8ca270c6f1dde3f04f3b36958089` — the revision pinned by the OpenWrt 25.12.6 `kmod-nat46` package | `001`–`004`, `006`, `007`, unchanged (apply in order) | Building against the stock OpenWrt 25.12.6 package source as shipped in the SDK |
| `upstream-master/` | `14efd846c7821a394a563c6df4ce18ae984d1144` (current upstream/master) | `14efd84-perf.patch` — `git diff upstream/master..HEAD -- nat46/` at merge commit `51e27ad` | Building against current upstream, or reviewing the fork's delta over upstream in one patch |

Verified on 2026-12-14: on a clean `14efd84` checkout,
`git apply --check patches/upstream-master/14efd84-perf.patch` passes, and after
applying it the `nat46/` tree is identical to HEAD's `nat46/`.

## Legacy series (`04923c5/`) diverges from upstream — read before use

The `04923c5/` series (`001`–`004`, `006`, `007`) is kept verbatim for
reproducing the historical build against the stock OpenWrt 25.12.6
`kmod-nat46` source. It is based on upstream `04923c51` (2025-04-23).
Verified by applying the series to a clean `04923c51` checkout: most
later upstream hardening is **already covered in equivalent form** by
the fork's P2/P3 patches, and only the following divergences are real:

**Missing from the legacy series:**

* `bcbd3e3` — require `CAP_NET_ADMIN` for `/proc/net/nat46/control`
  writes; the legacy base lets any writer issue control commands.
* `927d60f` — bounds checking of `v6_pref_len`/`v4_pref_len`/`ea_len`/
  `psid_offset` during rule parsing; the legacy parser accepts
  out-of-range lengths.
* `b983bab` — ICMPv6 parameter-pointer fixup in
  `nat46_fixup_icmp_parameterprob`/`nat46_fixup_icmp_dest_unreach`
  (the `FIXME`s remain in the legacy base).
* `795210f` — `is_nat46()` OOB guard: refuse devices whose
  `netdev_ops` is not nat46's before touching `netdev_priv()`
  (recent kernels allocate no priv slack for `sizeof_priv == 0`
  devices such as `lo`, so the unconditional priv access is a KASAN
  out-of-bounds read on module unload/lookup). The legacy
  `is_nat46()` dereferences the priv unconditionally.
* `bff2c2a` — netns field spelling: the legacy series still sets
  `dev->netns_local` for kernels `< 6.15.0` with no `netns_immutable`
  branch, so on 6.12.114+ (where the rename backport removed the old
  field) it is a **build failure**, not merely a weaker gate.
* `1aca482` — DS-field translation in both directions (ignore
  TOS/traffic class together via `ip_tos_ignore`). The legacy base's
  v6→v4 direction leaves TOS = 0; that behaviour comes from the
  `04923c5` base, not from this fork's patches.
* Cosmetics only (no behaviour change, listed for completeness):
  `42d5da5` — replace `printk` with `pr_*` macros (the legacy tree
  still has bare `printk` in `nat46-glue.c`/`nat46-module.c`/
  `nat46-netdev.c`); `adb2f72` — `pairs[0]` → `pairs[]` flexible
  array member in `nat46_instance_t` (silences a spurious UBSAN
  complaint; the legacy header still declares `pairs[0]`).

**Already covered by the legacy series (equivalents of upstream fixes
landed in `04923c5..14efd84`), so do not list them as missing:**

* Inner-packet minimum-length and ICMPv6 error checks
  (`f2bb2eb`/`7314a17`/`f1ee869`/`daa43c1` equivalents, in patch 003 —
  note upstream `47e678b` was reverted by `76e247f` and replaced by
  `7314a17`).
* IPv4 header-growth sizing from the actual IHL
  (`5d81428`/`ea5d7bd` equivalents: `header_len` vs `tot_len`/`skb->len`
  validation, signed `header_delta`, `dev_kfree_skb_any`; patches 001/003).
* Instance lookup/swap serialization, publish-config-only-after-parse,
  and the RCU-protected config dump (`1647445`/`9d951fc`/`14efd84`
  equivalents in RCU form; patches 002+003).

Do not build a new deployment from the legacy series expecting the
missing items above. **The recommended source is the consolidated
upstream-master base** (`patches/upstream-master/14efd84-perf.patch`,
or better the fork pin below at the merged commit), which contains
the upstream fixes plus the fork's performance work. The legacy
series is retained only so the historical `-r6` artifact remains
reproducible; it is not regenerated here.

## Recommended: pin the fork instead of re-applying patches

Preferred over either patch series: point the OpenWrt `kmod-nat46` package at
this fork at the merged commit. Validated recipe for
`package/kernel/nat46/Makefile` in the 25.12.6 SDK:

```make
PKG_SOURCE_URL:=https://github.com/tosomax/nat46.git
PKG_SOURCE_PROTO:=git
PKG_SOURCE_VERSION:=51e27add941b61f7ea6a8bc4d8e8bd9b2fc7809e
PKG_SOURCE_DATE:=2026.12.14
PKG_MIRROR_HASH:=skip
PKG_RELEASE:=9
```

Notes:

* `PKG_MIRROR_HASH:=skip` is required — without it the download fails with
  `Cannot find appropriate hash command`.
* `PKG_RELEASE` must be set before the `$(eval $(call KernelPackage,nat46))`
  line (see `docs/BUILD.md`). Historical note (2026-12-14): at the time of the
  `51e27ad` merge, the `-r9` package from this 25.12.6 pin had **not been built
  yet** and the artifact installed on the router was `-r8` (`b750caa`). Since
  then the 25.12.6 / 6.12.112 build was produced as
  `kmod-nat46-6.12.112.2026.12.22~9cf26317-r9` (historical; hashes in
  `docs/BUILD.md` §4), superseded on 2026-12-22 by the **current** build
  `kmod-nat46-6.12.122.2026.12.22~9cf26317-r10` on OpenWrt 25.12.7 / kernel
  6.12.122 (see `docs/BUILD.md`, first section).
* Remove any residual patches under `package/kernel/nat46/patches/` in the SDK:
  the pinned fork source at `51e27ad` already contains upstream fixes and all
  performance patches merged, so re-applying them would fail or double-apply.
* The 25.12.6 / `-r9` recipe above was for the historical 6.12.112 kernel;
  the resulting package from that exact `51e27ad` pin
  (`kmod-nat46-6.12.112.2026.12.14~51e27ad-r9.apk`) was never the installed
  artifact (historically `-r8` `b750caa` on 2026-12-13, then `~9cf26317-r9`,
  now `~9cf26317-r10`). See `docs/BUILD.md` for the current 25.12.7 build.
