# Reproducible build — kmod-nat46 for OpenWrt 25.12.6 / mediatek/filogic

This document reproduces the build that produced the validated patched module. All paths are
relative to a work directory of your choice (`WORK` below); **no absolute paths from the original
build host are used**. No root privileges and no router access are needed: the build runs in a
non-root Docker container.

## 0. Prerequisites and disk

* Linux x86_64 host with Docker (daemon running, user allowed to use it), `curl`, `tar`, `zstd`,
  `git`, `sha256sum`. No host compiler is required — the SDK toolchain runs inside the container.
* ~2–3 GiB free disk (SDK tar ~253 MB, extracted SDK ~1.5 GB, build dirs).
* Avoid `tmpfs` for the SDK: use a normal disk-backed directory.

```sh
export WORK="${WORK:-$PWD/nat46-sdk-work}"
mkdir -p "$WORK"/{dl,artifacts,home,container,sdk}
```

## 1. SDK download and checksum

```
URL: https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic/openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64.tar.zst
SHA256: 1c04ac47bdfc361d6aab299eb520d570e368013dedcb8d29cf39dc7168ae642e
```

```sh
cd "$WORK/dl"
curl -fL --retry 3 -O \
  https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic/openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64.tar.zst
echo '1c04ac47bdfc361d6aab299eb520d570e368013dedcb8d29cf39dc7168ae642e  openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64.tar.zst' | sha256sum -c -

cd "$WORK"
zstd -dc dl/openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64.tar.zst \
  | tar -xf - -C sdk --strip-components=1
```

The SDK already ships a prepared `linux-6.12.112` tree and the `aarch64_cortex-a53_gcc-14.3.0_musl`
toolchain. Relevant kernel config: `CONFIG_HZ=100`, `CONFIG_LOCALVERSION=""`, `CONFIG_SMP=y`,
`CONFIG_MODULE_UNLOAD=y` → vermagic `6.12.112 SMP mod_unload aarch64`.

## 2. Host-tools container

`container/Dockerfile` in this repository is the exact recipe used (Debian 12 slim +
build-essential, flex/bison, ncurses/openssl/zlib/elf dev headers, python3, patch, zstd, git,
etc.); previously it only existed as `$WORK/container/Dockerfile` on the build host. Either way:

```sh
docker build -t nat46-sdk-build -f container/Dockerfile container/   # from the repo root
# historically, with the file copied to $WORK/container/Dockerfile:
# docker build -t nat46-sdk-build "$WORK/container"
```

The runner (`scripts/run-in-sdk.sh` in this repo) resolves the Dockerfile in this order:
`$DOCKERFILE` → `<repo>/container/Dockerfile` → `$WORK/container/Dockerfile`, and builds the
`nat46-sdk-build` image automatically if it is missing (override with `IMAGE=`, `DOCKER_BIN=`,
`DOCKER_USER=`). It maps `$WORK` to `/work` inside the container, uses uid/gid 1000 so no
root-owned files appear, and executes its arguments **as the container command** (it does not
prepend `make` — the caller supplies the command, e.g. `make defconfig`):

```sh
WORK="$WORK" scripts/run-in-sdk.sh make defconfig
```

`make defconfig` is **mandatory**: without `.config` the target drops into interactive `menuconfig`
and fails with `Error opening terminal: unknown`.

## 3. Package source and patches

The OpenWrt `kmod-nat46` Makefile pins the source to `04923c51` from `ayourtch/nat46`.
The current source for this fork is **upstream master `14efd84` + merges, plus the
robustness fixes on `fix/nat46-robustness`** (`22a3d4e` review fixes, `5f41cdc` `/proc`
parser, `f73c375` staged-test ping retry) — see `docs/UPSTREAM-SYNC.md`. The module +
apk installed permanently on the GL-MT6000 on 2026-12-22 are the **r9** artefacts in §4.
Preferred build:
pin the fork in the Makefile instead of re-applying patches:

```sh
mkdir -p "$WORK/sdk/package/kernel/nat46"
curl -fsSL -o "$WORK/sdk/package/kernel/nat46/Makefile" \
  https://raw.githubusercontent.com/openwrt/openwrt/v25.12.6/package/kernel/nat46/Makefile
```

```make
PKG_SOURCE_URL:=https://github.com/tosomax/nat46.git
PKG_SOURCE_PROTO:=git
PKG_SOURCE_VERSION:=f73c375e453695f63801b775c10610acd5db790a
PKG_SOURCE_DATE:=2026.12.22
PKG_MIRROR_HASH:=skip
PKG_RELEASE:=9
```

* `PKG_MIRROR_HASH:=skip` is required; without it the download fails with
  `Cannot find appropriate hash command`.
* `PKG_RELEASE:=9` must be set **before** the `$(eval $(call KernelPackage,nat46))` line.
  The pin above is the recommended one (branch HEAD is also fine). Honest note on the
  installed r9 apk: it was built with `scripts/build-patched.sh MODE=local` from the tree
  of commit `5f41cdcc66bc0db3958ac146efb42176df250483`; the local snapshot commit
  `9cf26317` appearing in its version string (`~9cf26317-r9`) has the same module
  sources (inner stamper; the `nat46/modules/*` sources are byte-identical (the snapshot differs only by the empty tracked file `test-harness/test-data/captured/.keep`, absent in the snapshot)),
  `f73c375e453695f63801b775c10610acd5db790a` adds only the staged-test
  ping-retry script fix and changes no module code, and later docs-only commits change
  no code. A fork-pinned rebuild from `f73c375…` therefore reproduces the same module
  sources; only the version stamper differs.
* Remove any residual patches in `$WORK/sdk/package/kernel/nat46/patches/`: the pinned
  fork source already has the upstream fixes and all performance patches merged.

```sh
# in $WORK/sdk/package/kernel/nat46/Makefile: set the variables above, then
rm -f "$WORK/sdk/package/kernel/nat46/patches/"*.patch
./run-in-sdk.sh make -j4 package/kernel/nat46/clean || true
./run-in-sdk.sh make -j4 package/kernel/nat46/compile
```

> **Which Makefile?** `nat46/Makefile` in this repo is the *upstream* package Makefile
> (as shipped for a standalone build; `PKG_VERSION:=0000000`) — **do not pin versions
> there**. The pin above goes in the **OpenWrt SDK's**
> `$WORK/sdk/package/kernel/nat46/Makefile`. `scripts/build-patched.sh` automates exactly
> that pinning (and refuses to run `MODE=legacy` on a non-stock SDK Makefile).

Stock build (no patches, for comparison): `./run-in-sdk.sh make -j4 package/kernel/nat46/compile`
with the unmodified OpenWrt Makefile. Note: the compile also builds the whole
`package/kernel/linux` dependency (the slow part, ~3 min on 12 cores). The stock `.apk`
produced with `-r1` is byte-identical to the package installed on the validated device;
the fork pin above (`PKG_RELEASE:=9`, `f73c375…`) is the **recommended** build path, but
the r9 package actually installed on 2026-12-22 was built with `MODE=local` from the
`5f41cdc…` tree (snapshot stamper `9cf26317`, same `nat46/modules/*` sources — see §3).

`scripts/build-patched.sh` (env-driven, run from the workstation) implements the pinning
above and the historical alternatives. Modes (`MODE=`, default `fork`):

| Mode | Source pinned in the SDK Makefile | `PKG_RELEASE` | Notes |
|---|---|---|---|
| `fork` (default) | this fork at `FORK_VERSION` (default: repo `HEAD`); `FORK_URL` default `https://github.com/tosomax/nat46.git`, `PKG_MIRROR_HASH:=skip`, patches dir emptied | 9 (`PKG_RELEASE=`) | **Committed code only** — the script warns loudly if the repo is dirty. On `fix/nat46-robustness` HEAD now includes `22a3d4e`/`5f41cdc`/`f73c375`. Use `FORK_VERSION=f73c375e453695f63801b775c10610acd5db790a` for the recommended pin. |
| `local` | one-commit snapshot of the *working tree* in `$WORK/local-src/nat46`, used as a `file:///work/local-src/nat46` git source (the script computes the path from the `$WORK`-relative snapshot location — `$WORK` is mounted at `/work` in the container — and refuses if the snapshot is not under `$WORK`) | 9 | Intended for uncommitted branch fixes (unlike `fork`, it includes them). **This is how the installed r9 apk was built** (2026-12-22, from the `5f41cdc…` tree; snapshot stamper `9cf26317` — same `nat46/modules/*` sources byte for byte, differs only by the empty `.keep` file above; see the pin note). |
| `legacy` | stock `04923c51`, with `patches/04923c5/00*.patch` (001–004, 006, 007) copied in | 2 (`LEGACY_PKG_RELEASE=`) | Refuses a non-stock SDK Makefile instead of silently building the wrong source. Historical reproduction path only (see `patches/README.md` for what the legacy series lacks vs upstream). |

Common behaviour: optional `SDK_SHA256=` verification of a tarball already in `$WORK/dl`;
`$WORK/artifacts/$MODE/` (`OUTDIR`) is **removed and recreated before the build**, so stale
artefacts cannot satisfy this run's checks; mandatory `make defconfig` when
`$WORK/sdk/.config` is absent. After compiling, the script **requires** both `nat46.ko` and a
`kmod-nat46*.apk` in `OUTDIR` (missing either fails the run) and checks the built module's
vermagic against `EXPECTED_VERMAGIC` (default `6.12.112 SMP mod_unload aarch64`,
`EXPECTED_KERNEL=` overrides the release part; mismatch fails). The r9 package installed and validated on 2026-12-22 was built by this process in
`MODE=local` (not the `fork` pin); its hashes/sizes are in §4 (recompute for your own build).

Useful sanity checks before building — verify the patches still apply on fresh trees:

```sh
# Consolidated patch vs current upstream base
git clone https://github.com/ayourtch/nat46.git /tmp/nat46-applycheck
cd /tmp/nat46-applycheck
git checkout -q 14efd846c7821a394a563c6df4ce18ae984d1144
git apply --check /path/to/this-repo/patches/upstream-master/14efd84-perf.patch

# Legacy series vs the OpenWrt 25.12.6 pin
git checkout -q 04923c51039e8ca270c6f1dde3f04f3b36958089
for p in /path/to/this-repo/patches/04923c5/00*.patch; do git apply --check "$p" && git apply "$p"; done
```

## 4. Verification

Expected metadata (`modinfo` on the built module / `apk adbdump` on the package):

| Field | Expected |
|---|---|
| `uname -r` / kernel release | `6.12.112` |
| `modinfo -F vermagic` | `6.12.112 SMP mod_unload aarch64` |
| `modinfo -F depends` | `nf_defrag_ipv6` |
| apk name/version | installed: `kmod-nat46-6.12.112.2026.12.22~9cf26317-r9` (built `MODE=local` from the `5f41cdc…` tree, snapshot stamper `9cf26317`; `nat46/modules/*` byte-identical, only the empty `test-harness/test-data/captured/.keep` differs; recommended fork pin `f73c375…` changes no module code) |
| apk kernel dependency | `kernel=6.12.112~f0a7348f9cb959e1bf4d0447669b031e-r1` |
| apk arch | `aarch64_cortex-a53` |
| apk files | `etc/modules.d/33-nat46`, `lib/apk/packages/kmod-nat46.list`, `lib/modules/6.12.112/nat46.ko` |

Reference hashes from the validated build tree (informational — rebuild hashes depend on the
toolchain/SDK extraction and on strip settings; **always recompute for your own build**):

| Artifact | Size | SHA256 |
|---|---|---|
| SDK tar | 252756332 | `1c04ac47bdfc361d6aab299eb520d570e368013dedcb8d29cf39dc7168ae642e` |
| stock `nat46.ko` (identical to the module installed on the device) | 41784 | `bcf5e0392d856465c54d40ef539c390bd659775e14d14fa5d50e2b081d33dee6` |
| stock `nat46.unstripped.ko` | 280544 | `718a3e74fef3387248fa161ebb99db3a587250f85a294aff761220f90d02da6d` |
| stock apk `-r1` | 16411 | `e74e2838bb9d7ea8a28392f1739cc000c5a96270e286aee7e25c267ec438fe29` |
| patched `nat46.ko` (r6, installed/stripped; historical, pre-merge) | 58720 | `082a3c2aade518f8cc5ad66d3b7fafc0fbd146a489dd8019ca94f714dc64cbf6` |
| patched apk `-r6` (001-004 + 006 + 007; historical, pre-merge) | 22725 | `a8f8ae7ec3b939eba5030f36d6dde854d3450ff16de93e500c1403003f1c5cc4` |
| current `nat46.ko` (r9, stripped, **validated on hardware 2026-12-22**, installed) | 65728 | `0cc76e02f09c519ec796e87b051392f5c4b1c7be4d48eb98d2ca38f71d0f6167` |
| current `nat46.unstripped.ko` (r9) | 399896 | `17d6d62775f42e2ea971d68474799c78752dd01f1f141f832fcd05114de33d42` |
| current apk `kmod-nat46-6.12.112.2026.12.22~9cf26317-r9` (**validated on hardware 2026-12-22**, installed) | 25252 | `fb4d26db424f768d3ac8f386a20fa00d214154635033478115331f3cebeb1e75` |

The r9 rows were built on 2026-12-22 with `scripts/build-patched.sh MODE=local`
(tree of `5f41cdc…`, snapshot stamper `9cf26317`; see the pin note in §3), loaded
volatile from `/tmp` (automatic rollback correctly restored the on-disk module when
a staged-test ping raced the fw4 reload; a clean staged-test rerun with the `f73c375`
retry fix is still to do), then installed permanently via `apk` on a GL-MT6000
(kernel 6.12.112) and validated live (netifd config/insert, `/proc` fastpath line,
error propagation, ping, HTTPS download, paired benchmark — see
`docs/ROBUSTNESS-TODO.md` and `docs/BENCHMARKS.md`). Local copies verified on the
build host under `artifacts/local/` (`…-r9.apk`, `nat46.ko`, `nat46.unstripped.ko`)
match the sizes/hashes above. The r6 rows above stay as the historical pre-merge
reference. **Container:** `container/Dockerfile` in this repo (§2) is the build
recipe; no change was needed for r9.

`modinfo` comparison against a stock device (read-only check) must show identical vermagic, depends,
`.ko` size and apk kernel version/arch; a kmod with a different vermagic can be accepted by `apk` and
still fail to load, so do not treat apk dependency resolution as a safety net.

## 5. Build log observations

The successful patched build compiled all four translation units (`nat46-netdev.o`, `nat46-module.o`,
`nat46-core.o`, `nat46-glue.o`), ran MODPOST, linked `nat46.ko` and created the apk with RC=0.
Warnings in the log are generic to the SDK feeds (missing optional firmware modules, `type
redefinition` in `tmp/.config-package.in`, `defaults for choice values not supported`) and not from
the nat46 sources.

## 6. What is intentionally absent

No flashing, `insmod`, `apk add`, reboot or any other router change is part of this build pipeline.
Binary artifacts are excluded by `.gitignore`; publish the hashes above (recomputed) instead.
