# Patches — two bases

This fork's performance work exists against two upstream bases. Nothing is lost:
the older series is kept verbatim, and the current state is also available as a
single consolidated patch.

| Directory | Base | Contents | When to use |
|---|---|---|---|
| `04923c5/` | `04923c51039e8ca270c6f1dde3f04f3b36958089` — the revision pinned by the OpenWrt 25.12.6 `kmod-nat46` package | `001`–`004`, `006`, `007`, unchanged (apply in order) | Building against the stock OpenWrt 25.12.6 package source as shipped in the SDK |
| `upstream-master/` | `bcbd3e3df42cee2caf1e98aad844f0203e90d896` (current upstream/master) | `bcbd3e3-perf.patch` — `git diff upstream/master..HEAD -- nat46/` at merge commit `b750caa` | Building against current upstream, or reviewing the fork's delta over upstream in one patch |

Verified on 2026-12-13: on a clean `bcbd3e3` checkout,
`git apply --check patches/upstream-master/bcbd3e3-perf.patch` passes, and after
applying it the `nat46/` tree is identical to HEAD's `nat46/`.

## Recommended: pin the fork instead of re-applying patches

Preferred over either patch series: point the OpenWrt `kmod-nat46` package at
this fork at the merged commit. Validated recipe for
`package/kernel/nat46/Makefile` in the 25.12.6 SDK:

```make
PKG_SOURCE_URL:=https://github.com/tosomax/nat46.git
PKG_SOURCE_PROTO:=git
PKG_SOURCE_VERSION:=b750caab3a2d2d330917cf257ba5a2ae89c94ee2
PKG_SOURCE_DATE:=2026.12.13
PKG_MIRROR_HASH:=skip
PKG_RELEASE:=8
```

Notes:

* `PKG_MIRROR_HASH:=skip` is required — without it the download fails with
  `Cannot find appropriate hash command`.
* `PKG_RELEASE` must be set before the `$(eval $(call KernelPackage,nat46))`
  line (see `docs/BUILD.md`).
* Remove any residual patches under `package/kernel/nat46/patches/` in the SDK:
  the pinned fork source at `b750caa` already contains upstream fixes and all
  performance patches merged, so re-applying them would fail or double-apply.
* Resulting package: `kmod-nat46-6.12.112.2026.12.13~b750caab-r8.apk`
  (see `docs/BUILD.md` §4 for hashes; built, pending on-hardware validation).
