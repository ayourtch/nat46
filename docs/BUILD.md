# Reproducible build — kmod-nat46 for OpenWrt 25.12.7 / mediatek/filogic

This document reproduces the build that produced the validated patched module: the **current
r10** build for OpenWrt 25.12.7 / kernel 6.12.122 (first section below), and the **historical,
compatible only with OpenWrt 25.12.6 / kernel 6.12.112** r9 build (kept in the numbered
sections §0–§6). Both use the **same module sources** (`9cf26317` snapshot of
`fix/nat46-robustness`; no code change for 25.12.7). All paths are relative to a work
directory of your choice (`WORK` below); **no absolute paths from the original build host are
used**. No root privileges and no router access are needed: the build runs in a non-root
Docker container.

## Build for OpenWrt 25.12.7 / kernel 6.12.122 (r10)

The current module installed on the GL-MT6000 on **2026-12-22** is
`kmod-nat46-6.12.122.2026.12.22~9cf26317-r10` (vermagic
`6.12.122 SMP mod_unload aarch64`, `depends: nf_defrag_ipv6`). **No module source change**
versus the r9 snapshot `9cf2631718e9bf4c109383683b81794cb0bcc926` of
`fix/nat46-robustness` (`nat46/modules/*` byte-identical; the snapshot differs only by the
empty tracked `test-harness/test-data/captured/.keep`). A rebuild was necessary because
6.12.112 → 6.12.122 changes `vermagic` **and** the `sk_buff` ABI, so the r9 `.ko` cannot be
loaded on 6.12.122.

### SDK and target

```
URL: https://downloads.openwrt.org/releases/25.12.7/targets/mediatek/filogic/openwrt-sdk-25.12.7-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64.tar.zst
SHA256: de190954b4beff475f1b1a4dcd076ad55612a66ab3db4e01abada876ef8348bb
size: 252934447 B
```

The SDK ships a prepared `linux-6.12.122` tree and the
`aarch64_cortex-a53_gcc-14.3.0_musl` toolchain; `CONFIG_HZ=100`,
`CONFIG_LOCALVERSION=""`, `CONFIG_SMP=y`, `CONFIG_MODULE_UNLOAD=y` → vermagic
`6.12.122 SMP mod_unload aarch64`. Target release `25.12.7 r33553-be3d18fc70`.
The ImageBuilder used for the upgrade image
(`openwrt-imagebuilder-25.12.7-mediatek-filogic.Linux-x86_64.tar.zst`,
SHA256 `b858d8c0d7d9dce0dd36c462de5c8663729348df3b1e9fb64fe76ce4bda7d632`)
is a separate artefact, only for building the flash image.

### Differences vs the 25.12.6 / r9 build (§0–§6)

| Field | 25.12.6 / r9 (historical) | 25.12.7 / r10 (current) |
|---|---|---|
| SDK tar SHA256 | `1c04ac47bdfc361d6aab299eb520d570e368013dedcb8d29cf39dc7168ae642e` | `de190954b4beff475f1b1a4dcd076ad55612a66ab3db4e01abada876ef8348bb` |
| Prepared kernel | `linux-6.12.112` | `linux-6.12.122` |
| `staging_dir/.../kernel.version` | `6.12.112~f0a7348f9cb959e1bf4d0447669b031e-r1` | `6.12.122~d8fec27422a1f85c9ef6749beff86102-r1` |
| `PKG_RELEASE` (before `KernelPackage` eval) | `9` | `10` |
| `PKG_SOURCE_VERSION` / `PKG_SOURCE_DATE` | `9cf2631718e9bf4c109383683b81794cb0bcc926` / `2026.12.22` | unchanged |
| apk name / kernel dependency | `kmod-nat46-6.12.112.2026.12.22~9cf26317-r9`, `kernel=6.12.112~f0a7348f…` | `kmod-nat46-6.12.122.2026.12.22~9cf26317-r10`, `kernel=6.12.122~d8fec27422a1f85c9ef6749beff86102-r1` |
| apk module path | `lib/modules/6.12.112/nat46.ko` | `lib/modules/6.12.122/nat46.ko` |

> **Script defaults (unchanged in this commit):** `scripts/build-patched.sh` still has
> the **25.12.6 / kernel 6.12.112** defaults (`EXPECTED_KERNEL=6.12.112`,
> `EXPECTED_VERMAGIC="6.12.112 SMP mod_unload aarch64"`, `PKG_RELEASE=9`,
> `$WORK/dl/openwrt-sdk-25.12.6-*.tar.zst` lookup and 25.12.6 layout notes). It was
> **not modified** for 25.12.7. Although it accepts
> `EXPECTED_KERNEL=6.12.122 EXPECTED_VERMAGIC="6.12.122 SMP mod_unload aarch64"
> PKG_RELEASE=10` overrides, its SDK tarball lookup is 25.12.6-specific, so the r10
> build used the 25.12.7 SDK/Makefile recipe below in a separate `$WORK` (leaving the
> 25.12.6 work directory untouched).

### Exact r10 build steps (reproducible)

All paths are relative to a fresh `$WORK`; the container recipe is `container/Dockerfile`
and the runner is `scripts/run-in-sdk.sh` (§2).

1. Download and verify the 25.12.7 SDK, then extract:
   ```sh
   export REPO="${REPO:-$PWD}"   # path to this repo (for scripts/run-in-sdk.sh)
   export WORK="${WORK:-$PWD/nat46-sdk-work}"
   mkdir -p "$WORK"/{dl,sdk,build,artifacts,home}
   cd "$WORK/dl"
   curl -fL --retry 3 -O \
     https://downloads.openwrt.org/releases/25.12.7/targets/mediatek/filogic/openwrt-sdk-25.12.7-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64.tar.zst
   echo 'de190954b4beff475f1b1a4dcd076ad55612a66ab3db4e01abada876ef8348bb  openwrt-sdk-25.12.7-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64.tar.zst' | sha256sum -c -
   cd "$WORK"
   zstd -dc dl/openwrt-sdk-25.12.7-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64.tar.zst \
     | tar -xf - -C sdk --strip-components=1
   ```
2. Stage the source snapshot `build/local-src/nat46` (commit
   `9cf2631718e9bf4c109383683b81794cb0bcc926`, with `.git`) and put
   `nat46-2026.12.22~9cf26317.tar.zst` (151006 B, sha256
   `9982852cb6938c179eaa2e4ef8525ba409053e1d87a82c194f78d379cb81f675`) in
   `$WORK/sdk/dl/` (or let the Makefile generate it from
   `file:///work/build/local-src/nat46`). **`9cf26317` is a local single-commit snapshot,
   not a commit in the public repo:** it was created by `scripts/build-patched.sh` in
   `MODE=local` from the `fix/nat46-robustness` tree at HEAD `5f41cdc` (an inner stamper
   commit; `nat46/modules/*` sources are byte-identical to the branch, differing only by
   the empty tracked `test-harness/test-data/captured/.keep` absent in the snapshot).
   The exact r10 apk hash `500b5e17…35bad80b` is reproducible **only** with that
   snapshot and the same `PKG_SOURCE_DATE:=2026.12.22` / `PKG_SOURCE_VERSION:=9cf26317…`
   / `PKG_RELEASE:=10`; building from the branch HEAD or a fork pin (`f73c375…` or later)
   yields the same module content but a different version stamper/version string and
   therefore different artefact hashes.
3. In `$WORK/sdk/package/kernel/nat46/Makefile` (the **SDK** Makefile, not this repo's
   upstream `nat46/Makefile`), starting from the official `v25.12.7` Makefile, set:
   ```make
   PKG_SOURCE_URL:=file:///work/build/local-src/nat46
   PKG_SOURCE_DATE:=2026.12.22
   PKG_SOURCE_VERSION:=9cf2631718e9bf4c109383683b81794cb0bcc926
   PKG_MIRROR_HASH:=skip
   PKG_RELEASE:=10
   ```
   with `PKG_RELEASE:=10` **before** `$(eval $(call KernelPackage,nat46))` (and keep
   `EXTRA_CFLAGS="-DNAT46_VERSION=\"$(PKG_SOURCE_VERSION)\""` so `dmesg` reports the
   version); empty `sdk/package/kernel/nat46/patches/`.
4. Build and verify:
   ```sh
   cd "$WORK"
   RUN="$REPO/scripts/run-in-sdk.sh"
   WORK="$WORK" "$RUN" make defconfig
   WORK="$WORK" "$RUN" make -j4 package/kernel/nat46/compile
   # optional reproducibility check (clean package rebuild was byte-identical):
   WORK="$WORK" "$RUN" make -C /work/sdk package/kernel/nat46/clean
   WORK="$WORK" "$RUN" make -C /work/sdk package/kernel/nat46/compile V=s
   # collect the apk and the stripped .ko from inside it:
   apk="$(ls -t "$WORK"/sdk/bin/targets/mediatek/filogic/packages/kmod-nat46-*-r10.apk | head -1)"
   "$WORK/sdk/staging_dir/host/bin/apk" adbdump "$apk"
   "$WORK/sdk/staging_dir/host/bin/apk" extract --allow-untrusted "$apk"
   sha256sum "$apk" "$WORK"/lib/modules/6.12.122/nat46.ko
   modinfo "$WORK"/lib/modules/6.12.122/nat46.ko | grep -E 'vermagic|depends'
   ```
   Compare against the hashes in the table below; `make compile` also builds
   `package/kernel/linux` (the slow part, ~2.5–3 min on 12 cores).

### Compatibility checks (6.12.112 → 6.12.122)

* **`netns_immutable`:** `include/linux/netdevice.h` renamed `netns_local` →
  `netns_immutable`. The gate already present in `nat46/modules/nat46-netdev.c` (upstream
  `bff2c2a`: `#if LINUX_VERSION_CODE < KERNEL_VERSION(6,12,114) || ...`) selects
  `dev->netns_immutable = true` for 6.12.122 — **no source patch needed**.
* **Symbols:** `nm -u` on the stripped r10 `.ko` yields **71 undefined symbols**, an
  identical set to r9, all 71 present in 6.12.122 `Module.symvers` with **identical CRCs**
  (0 CRC changes). `modinfo`: `vermagic: 6.12.122 SMP mod_unload aarch64`,
  `depends: nf_defrag_ipv6`, params `debug`, `zero_csum_pass`, `ip_tos_ignore`.
* **Build:** `make defconfig`, then `make -j4 package/kernel/nat46/compile` in the
  `nat46-sdk-build` container (§2): RC=0, no warnings in the four nat46 translation units,
  `MODPOST` + `apk mkpkg`; a clean rebuild was byte-identical (reproducible).

### r10 artefacts (validated on hardware 2026-12-22)

| Artifact | Size | SHA256 |
|---|---|---|
| SDK tar (25.12.7) | 252934447 | `de190954b4beff475f1b1a4dcd076ad55612a66ab3db4e01abada876ef8348bb` |
| `kmod-nat46-6.12.122.2026.12.22~9cf26317-r10.apk` | 25264 | `500b5e170d41ee170f0b4da5ab5a2b2180197b37e45ecfc893d8155a35bad80b` |
| `nat46.ko` (stripped, inside the apk, installed as `/lib/modules/6.12.122/nat46.ko`) | 65736 | `95da4fc324e33e8507d90b4f97ab6df8b9df5b405a2166532679de8bc3a096b3` |
| `nat46.unstripped.ko` (debug) | 400248 | `630cbef6579f870978252f6f424cb13ae687a0805457d0d491a3b6ca3c72c845` |

`apk adbdump`: `arch: aarch64_cortex-a53`, `installed-size: 65797`,
`depends: kernel=6.12.122~d8fec27422a1f85c9ef6749beff86102-r1, kmod-nf-conntrack6`,
`provides: kmod-nat46-any`, files `etc/modules.d/33-nat46`,
`lib/apk/packages/kmod-nat46.list`, `lib/modules/6.12.122/nat46.ko`; unsigned
(`apk add --allow-untrusted`). Stock 25.12.7 package for rollback:
`kmod-nat46-6.12.122.2026.12.14~14efd846-r1.apk` (sha
`98e03e7976f10bc709a160b15b62b294cd4b96f037e7af0f264168aa670147fd`), with stock
`/lib/modules/6.12.122/nat46.ko` 46672 B sha
`07c0393d7281b8a81956881e656d5908b0172c2537de08ba191a3f4c36f35af9`.

Validation: staged RAM load from `/tmp/modules/6.12.122/nat46-test.ko`
(`LD_LIBRARY_PATH=/tmp insmod nat46-test`) + ~24 min soak with real traffic
(PIA/WireGuard, download/HTTPS), then
`apk add --no-network` + `20-nat46-singlepass` + reboot; final checks and benchmark in
`docs/RUNBOOK.md`, `docs/ROBUSTNESS-TODO.md` and `docs/BENCHMARKS.md`. As always, verify
vermagic on the target before installing: apk dependency resolution alone is not a safety net.

## Historical / compatible: build for OpenWrt 25.12.6 / kernel 6.12.112 (r9)

The numbered sections §0–§6 below reproduce the **r9** build (`~9cf26317-r9`, kernel
6.12.112). Kept for reference and for rebuilding against 25.12.6; the current 25.12.7
artefacts and hashes are in the section above.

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
The source for this fork is **upstream master `14efd84` + merges, plus the
robustness fixes on `fix/nat46-robustness`** (`22a3d4e` review fixes, `5f41cdc` `/proc`
parser, `f73c375` staged-test ping retry) — see `docs/UPSTREAM-SYNC.md`. The historical
25.12.6 / 6.12.112 module + apk validated on the GL-MT6000 on 2026-12-22 are the **r9**
artefacts in §4 (superseded on the device by r10 above, built from the same sources).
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
  historical installed r9 apk (25.12.6): it was built with `scripts/build-patched.sh MODE=local` from the tree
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
the historical r9 package installed on 2026-12-22 (25.12.6) was built with `MODE=local` from the
`5f41cdc…` tree (snapshot stamper `9cf26317`, same `nat46/modules/*` sources — see §3).

`scripts/build-patched.sh` (env-driven, run from the workstation) implements the pinning
above and the historical alternatives. Modes (`MODE=`, default `fork`):

| Mode | Source pinned in the SDK Makefile | `PKG_RELEASE` | Notes |
|---|---|---|---|
| `fork` (default) | this fork at `FORK_VERSION` (default: repo `HEAD`); `FORK_URL` default `https://github.com/tosomax/nat46.git`, `PKG_MIRROR_HASH:=skip`, patches dir emptied | 9 (`PKG_RELEASE=`) | **Committed code only** — the script warns loudly if the repo is dirty. On `fix/nat46-robustness` HEAD now includes `22a3d4e`/`5f41cdc`/`f73c375`. Use `FORK_VERSION=f73c375e453695f63801b775c10610acd5db790a` for the recommended pin. |
| `local` | one-commit snapshot of the *working tree* in `$WORK/local-src/nat46`, used as a `file:///work/local-src/nat46` git source (the script computes the path from the `$WORK`-relative snapshot location — `$WORK` is mounted at `/work` in the container — and refuses if the snapshot is not under `$WORK`) | 9 | Intended for uncommitted branch fixes (unlike `fork`, it includes them). **This is how the historical r9 apk was built** (2026-12-22, 25.12.6, from the `5f41cdc…` tree; snapshot stamper `9cf26317` — same `nat46/modules/*` sources byte for byte, differs only by the empty `.keep` file above; see the pin note). |
| `legacy` | stock `04923c51`, with `patches/04923c5/00*.patch` (001–004, 006, 007) copied in | 2 (`LEGACY_PKG_RELEASE=`) | Refuses a non-stock SDK Makefile instead of silently building the wrong source. Historical reproduction path only (see `patches/README.md` for what the legacy series lacks vs upstream). |

Common behaviour: optional `SDK_SHA256=` verification of a tarball already in `$WORK/dl`;
`$WORK/artifacts/$MODE/` (`OUTDIR`) is **removed and recreated before the build**, so stale
artefacts cannot satisfy this run's checks; mandatory `make defconfig` when
`$WORK/sdk/.config` is absent. After compiling, the script **requires** both `nat46.ko` and a
`kmod-nat46*.apk` in `OUTDIR` (missing either fails the run) and checks the built module's
vermagic against `EXPECTED_VERMAGIC` (default `6.12.112 SMP mod_unload aarch64`,
`EXPECTED_KERNEL=` overrides the release part; mismatch fails). The historical r9 package installed and validated on 2026-12-22 (25.12.6) was built by this process in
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

Expected metadata for the **historical 25.12.6 / r9** build (`modinfo` on the built module /
`apk adbdump` on the package; for the current 25.12.7 / r10 build see the first section):

| Field | Expected |
|---|---|
| `uname -r` / kernel release | `6.12.112` |
| `modinfo -F vermagic` | `6.12.112 SMP mod_unload aarch64` |
| `modinfo -F depends` | `nf_defrag_ipv6` |
| apk name/version | historical 25.12.6 install: `kmod-nat46-6.12.112.2026.12.22~9cf26317-r9` (built `MODE=local` from the `5f41cdc…` tree, snapshot stamper `9cf26317`; `nat46/modules/*` byte-identical, only the empty `test-harness/test-data/captured/.keep` differs; recommended fork pin `f73c375…` changes no module code) |
| apk kernel dependency | `kernel=6.12.112~f0a7348f9cb959e1bf4d0447669b031e-r1` |
| apk arch | `aarch64_cortex-a53` |
| apk files | `etc/modules.d/33-nat46`, `lib/apk/packages/kmod-nat46.list`, `lib/modules/6.12.112/nat46.ko` |

Reference hashes from the validated build tree (informational — rebuild hashes depend on the
toolchain/SDK extraction and on strip settings; **always recompute for your own build**):

| Artifact | Size | SHA256 |
|---|---|---|
| SDK tar | 252756332 | `1c04ac47bdfc361d6aab299eb520d570e368013dedcb8d29cf39dc7168ae642e` |
| 25.12.6 stock `nat46.ko` (historical; identical to the 25.12.6 stock module) | 41784 | `bcf5e0392d856465c54d40ef539c390bd659775e14d14fa5d50e2b081d33dee6` |
| stock `nat46.unstripped.ko` | 280544 | `718a3e74fef3387248fa161ebb99db3a587250f85a294aff761220f90d02da6d` |
| stock apk `-r1` | 16411 | `e74e2838bb9d7ea8a28392f1739cc000c5a96270e286aee7e25c267ec438fe29` |
| patched `nat46.ko` (r6, installed/stripped; historical, pre-merge) | 58720 | `082a3c2aade518f8cc5ad66d3b7fafc0fbd146a489dd8019ca94f714dc64cbf6` |
| patched apk `-r6` (001-004 + 006 + 007; historical, pre-merge) | 22725 | `a8f8ae7ec3b939eba5030f36d6dde854d3450ff16de93e500c1403003f1c5cc4` |
| historical 25.12.6 `nat46.ko` (r9, stripped, **validated on hardware 2026-12-22**) | 65728 | `0cc76e02f09c519ec796e87b051392f5c4b1c7be4d48eb98d2ca38f71d0f6167` |
| historical 25.12.6 `nat46.unstripped.ko` (r9) | 399896 | `17d6d62775f42e2ea971d68474799c78752dd01f1f141f832fcd05114de33d42` |
| historical 25.12.6 apk `kmod-nat46-6.12.112.2026.12.22~9cf26317-r9` (**validated on hardware 2026-12-22**) | 25252 | `fb4d26db424f768d3ac8f386a20fa00d214154635033478115331f3cebeb1e75` |

The historical r9 rows (25.12.6 / 6.12.112) were built on 2026-12-22 with
`scripts/build-patched.sh MODE=local`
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
