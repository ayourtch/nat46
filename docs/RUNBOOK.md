# Runbook — custom `kmod-nat46` on a GL-MT6000 (OpenWrt 25.12.7, kernel 6.12.122)

Context: GL.iNet GL-MT6000, OpenWrt `25.12.7 r33553-be3d18fc70`, kernel `6.12.122`,
MAP-T enabled (`map-wan6_4`), access from a workstation in the LAN via `ssh router`
(alias for `root@192.168.1.1`). All facts below come from **read-only** inspection.
This document is deployment guidance only — nothing here is executed by this repository.

Replace the example LAN address with your own if needed; `192.168.1.1` is used as the generic
gateway/router address throughout.

> **Status note (2026-12-22):** the current build
> `kmod-nat46-6.12.122.2026.12.22~9cf26317-r10` (see `docs/BUILD.md`, first section) **was
> installed permanently and validated on hardware on 2026-12-22** after upgrading the router
> to OpenWrt 25.12.7 / kernel 6.12.122 via an ImageBuilder custom image (patch files already
> in rootfs, stock `kmod-nat46-6.12.122.2026.12.14~14efd846-r1` at first boot): staged r10
> load in RAM from `/tmp/modules/6.12.122/nat46-test.ko` (`LD_LIBRARY_PATH=/tmp insmod
> nat46-test`), ~24 min soak (14:08:31 → 14:32:26) with real traffic PIA/WireGuard
> (download/HTTPS) with
> `# fastpath wan map-wan6_4 eth1.101` active, then `apk add --no-network` of r10 +
> `20-nat46-singlepass` + reboot. Final checks: `/lib/modules/6.12.122/nat46.ko` sha256
> `95da4fc324e33e8507d90b4f97ab6df8b9df5b405a2166532679de8bc3a096b3`, vermagic
> `6.12.122 SMP mod_unload aarch64`, pin `kernel=6.12.122~d8fec27422a1f85c9ef6749beff86102-r1`
> and `kmod-nat46><Q1e7wwxeVW/ig2CRKT1VK77cCtLrM=` in `/etc/apk/world`, MAP-T up,
> binding active, 2 flowtables, `rps_cpus=e`, `rx-gro-list off`, `flow_offloading=1/1`
> with patched fw4, SQM cake 285 Mbit, AGH/Tailscale/LuCI, no `BUG`/`WARNING`/`Oops`
> (`scripts/check-snapshot.sh` PASSed on the earlier 25.12.6 / r9 install; for r10 pass
> `EXPECTED_SHA256=95da4fc3…96b3` (current r10 ko) or the script arg `$1` — the default
> expected hash is the old stock `bcf5e039`; `KVER` is auto-detected via `uname -r`
> (override optional)). The §1 table below starts with the
> current 25.12.7 facts and keeps the 25.12.6 / 6.12.112 (r9, stock era) read-only
> snapshot as historical reference (r9 cannot be loaded on 6.12.122). Keep the stock
> 6.12.122 `.ko`/`.apk` for rollback as in §4–§5; promote only via the staged sequence
> in §3 (`scripts/staged-test.sh`, incl. the `f73c375` ping retry after `wait_map_up`
> while fw4 reloads; `KVER` is auto-detected via `uname -r`, so only adapt `MOD_NAME`
> for the staged filename and `EXPECTED_SHA256`/`EXPECTED_VERMAGIC` as needed).

---

## 0. Verdict

| Question | Honest answer | Difficulty |
|---|---|---|
| (a) How hard is installing the custom package? | The install itself is trivial (**3 commands with `apk`**, 4 with a staged test). The real work is *preparation*: backup + vermagic verification. | **2/5** if the `.apk` was built for exactly this kernel; **4/5** if vermagic/kernel do not match (apk refuses, or the module will not load). |
| (b) How hard is an immediate rollback to stock **without internet/WAN**? | With a pre-staged stock `.ko`: `cp` + `reboot` → **~30–60 s**, LAN only. With the stock `.apk` too: reinstall + reboot, ~1 min. With nothing staged: U-Boot reflash (~3 min) and loss of configuration. | **2/5** with files ready; **4/5** without. |
| (c) Bootloop / reflash risk? | Low for a well-prepared change. A panic **under traffic** does not need a reflash: the router reboots and SSH returns. A panic **in module init** happens before dropbear starts → bootloop without SSH → failsafe or U-Boot. Failsafe on this board is known to be unreliable (OpenWrt issue #17982 is still open); U-Boot web recovery is the floor plan. | **1–2/5**; reflash is **not** needed in most scenarios. |

---

## 1. Verified facts (commands + expected results)

Current state (25.12.7 / r10, verified 2026-12-22):

| Fact | Command / source |
|---|---|
| `OpenWrt 25.12.7 r33553-be3d18fc70`, kernel `6.12.122`, `aarch64_cortex-a53`, model `GL.iNet GL-MT6000` | `ssh router 'cat /etc/os-release; uname -r; cat /tmp/sysinfo/model'` |
| Installed package `kmod-nat46-6.12.122.2026.12.22~9cf26317-r10`; `/lib/modules/6.12.122/nat46.ko` **65736 bytes**, sha256 **`95da4fc324e33e8507d90b4f97ab6df8b9df5b405a2166532679de8bc3a096b3`**, `vermagic: 6.12.122 SMP mod_unload aarch64`, `depends: nf_defrag_ipv6` | `apk info kmod-nat46`, `sha256sum /lib/modules/6.12.122/nat46.ko`, `modinfo nat46` |
| apk deps: `kernel=6.12.122~d8fec27422a1f85c9ef6749beff86102-r1`, `kmod-nf-conntrack6`; `/etc/apk/world` pins that kernel and `kmod-nat46><Q1e7wwxeVW/ig2CRKT1VK77cCtLrM=`; required by `map-7` — do **not** remove it | `/lib/apk/db/installed`, `/etc/apk/world`, `apk info --rdepends kmod-nat46` |
| Stock 25.12.7 `.ko`: `/lib/modules/6.12.122/nat46.ko` **46672 bytes**, sha256 **`07c0393d7281b8a81956881e656d5908b0172c2537de08ba191a3f4c36f35af9`** (package `kmod-nat46-6.12.122.2026.12.14~14efd846-r1.apk`, sha `98e03e7976f10bc709a160b15b62b294cd4b96f037e7af0f264168aa670147fd`); saved in `/root/backup-flint/nat46.ko.stock-6.12.122` | `sha256sum /root/backup-flint/nat46.ko.stock-6.12.122`, `apk info -L kmod-nat46` |
| `# fastpath wan map-wan6_4 eth1.101`; `nat46` loaded (`lsmod: nat46 45056 0`), `/proc/net/nat46/control` has `add/insert/config map-wan6_4` | `cat /proc/net/nat46/control`, `lsmod`, `ifstatus wan6_4` |

Historical reference (dated 25.12.6 / 6.12.112 stock-era read-only snapshot, r9 era —
kept for provenance; **not** the current kernel/module):

| Fact | Command / source |
|---|---|
| `OpenWrt 25.12.6`, `6.12.112`, `aarch64_cortex-a53`, model `GL.iNet GL-MT6000` | `ssh router 'cat /etc/os-release; uname -r; cat /tmp/sysinfo/model'` |
| `/lib/modules/6.12.112/nat46.ko`, **41 784 bytes**, `vermagic: 6.12.112 SMP mod_unload aarch64`, `depends: nf_defrag_ipv6` | `ls -l`, `modinfo nat46` |
| Stock `.ko` SHA256 **`bcf5e0392d856465c54d40ef539c390bd659775e14d14fa5d50e2b081d33dee6`** | `sha256sum /lib/modules/6.12.112/nat46.ko` |
| Installed package `kmod-nat46-6.12.112.2025.04.23~04923c51-r1`; files: `etc/modules.d/33-nat46`, `lib/apk/packages/kmod-nat46.list`, `lib/modules/6.12.112/nat46.ko` | `apk info -L kmod-nat46` |
| apk deps: `kernel=6.12.112~f0a7348f9cb959e1bf4d0447669b031e-r1`, `kmod-nf-conntrack6`; required by `map-7` — do **not** remove it | `/lib/apk/db/installed`, `apk info --rdepends kmod-nat46` |
| Autoload: `/etc/modules.d/33-nat46` contains `nat46`; upstream Makefile declares `AUTOLOAD:=$(call AutoLoad,33,nat46)` | `cat /etc/modules.d/33-nat46`; [OpenWrt Makefile](https://git.openwrt.org/openwrt/openwrt/tree/?path=package%2Fkernel%2Fnat46%2FMakefile) |
| `nat46` loaded (`lsmod: nat46 32768 0`, refcount 0); `/proc/net/nat46/control` contains `add/insert/config map-wan6_4` | `lsmod`, `cat /proc/net/nat46/control` |
| `wan6_4` is dynamic (`proto map`, `l3_device map-wan6_4`, `dynamic: true`), created from `wan6` (dhcpv6, `option iface_map 'wan6_4'`) | `ifstatus wan6_4`, `ifstatus wan6`, `/etc/config/network` |
| `/lib/netifd/proto/map.sh`: for MAP-T it requires `[ -f /proc/net/nat46/control ]`; otherwise `UNSUPPORTED_TYPE` + `proto_block_restart`. Teardown uses `echo del $link > /proc/net/nat46/control` | `sed -n '95,135p' /lib/netifd/proto/map.sh`, `sed -n '205,220p'` |
| Boot order: `S10boot` (runs `/sbin/kmodloader`) → `S19dropbear` → `S20network` → `S50uhttpd` | `cat /etc/init.d/boot`, `ls -l /etc/rc.d/` |
| **`kernel.panic = 3`**, **`kernel.panic_on_oops = 1`**; `/dev/watchdog` present, `watchdogd` in `procd` | `cat /proc/sys/kernel/panic*`, `ps w`, `ls /dev/watchdog*` |
| Overlay: f2fs on `/dev/loop0` mounted at `/overlay`, root `overlayfs`; backup directory `/root/nat46-backup/`; `/tmp` is tmpfs | `df -h`, `mount`, `ls /root/nat46-backup/` |
| `uboot-envtools` installed; `/etc/fw_env.config` → `/dev/mmcblk0p1 0x0 0x80000`; `/proc/mtd` empty (eMMC, not MTD) | `fw_printenv`, `cat /etc/fw_env.config` |
| kmod feed pinned to the `6.12.112-1-f0a7348f…` kmods directory | `cat /etc/apk/repositories.d/distfeeds.list` |
| `nat46_init()` only does `pr_info` + `register_pernet_subsys()`; `/proc/net/nat46/control` is created in `nat46_ns_init`. **No datapath at init time** | `nat46/modules/nat46-module.c` |
| apk `3.0.5`; supports `--force-reinstall`, `--force-overwrite`, `--allow-untrusted`; **no** `--allow-downgrade` | `apk --version`, `apk add --help` |

---

## 2. How `nat46` is loaded at boot

1. `S10boot` calls `/sbin/kmodloader`, which reads `/etc/modules.d/` in numeric order and loads
   `nat46` from `/lib/modules/6.12.122/nat46.ko` (entry `33-nat46`). This is **not** netifd: netifd
   assumes `/proc/net/nat46/control` already exists.
2. Only later (`S20network`) `wan6` (dhcpv6 on `eth1.101`) and its dynamic MAP interface `wan6_4`
   start; `map.sh` writes `add/config/insert ... > /proc/net/nat46/control` to create `map-wan6_4`.

**If the module is missing or insmod fails:** `kmodloader` reports the error and boot **continues**;
`map.sh` cannot find `/proc/net/nat46/control` → `UNSUPPORTED_TYPE` + `proto_block_restart` → only
`map-wan6_4` stays down (no IPv4 via MAP-T). `br-lan`, the LAN address, DHCP, dropbear/SSH and WiFi
are unaffected: they do not depend on nat46. Exception: a **panic/oops in init** (see §6) prevents
boot from reaching dropbear.

---

## 3. Level 1 — staged install (**always** do this first)

Goal: try the custom module without touching the system module. If it goes wrong, the next reboot
automatically returns to stock.

### 3.1 Exact sequence

```sh
# 0) From the workstation: copy the custom .ko into a tmpfs module folder.
#    On OpenWrt 25.12.7 /sbin/insmod is kmodloader and looks modules up BY NAME
#    under /lib/modules/<version>/: `insmod /tmp/nat46.ko` fails with
#    "Failed to find nat46". kmodloader builds its search folders from
#    LD_LIBRARY_PATH, so a tmpfs load is (r10's staged filename was nat46-test.ko):
ssh router 'mkdir -p /tmp/modules/6.12.122'
cat nat46-custom.ko | ssh router 'cat > /tmp/modules/6.12.122/nat46-custom.ko'

# 1) Verify compatibility BEFORE loading it
ssh router 'sha256sum /tmp/modules/6.12.122/nat46-custom.ko; grep -a -o "vermagic=6.12.122 SMP mod_unload aarch64" /tmp/modules/6.12.122/nat46-custom.ko'
#    expected vermagic: 6.12.122 SMP mod_unload aarch64
#    (modinfo on the router only resolves files under /lib/modules; BusyBox modinfo
#    has no -F — for the on-disk module use
#    `modinfo /lib/modules/6.12.122/nat46.ko | sed -n "s/^vermagic:[[:space:]]*//p"`,
#    and for a tmpfs-staged file grep the embedded vermagic string as above)

# 2) Bring the MAP-T datapath down BEFORE rmmod — one atomic sequence, never
#    `ifdown wan6_4` (the dynamic interface); ifdown wan6 tears down wan6_4 too
ssh router 'ifdown wan6; sleep 1; ls /sys/class/net/ | grep -q map-wan6_4 && echo del map-wan6_4 > /proc/net/nat46/control; lsmod | grep nat46; awk "/^nat46 /{print}" /proc/modules'

# 3) Swap the module (if rmmod says "Module nat46 is in use": STOP, never rmmod -f)
ssh router 'rmmod nat46 && LD_LIBRARY_PATH=/tmp insmod nat46-custom && rm -f /tmp/modules/6.12.122/nat46-custom.ko && lsmod | grep nat46'
#    The .ko is deleted from tmpfs straight away; the loaded module stays in RAM.

# 4) Bring MAP-T back up (no `ifup wan6_4`: wan6 recreates it) and verify
ssh router 'ifup wan6; for i in $(seq 1 30); do ifstatus wan6_4 2>/dev/null | grep -q "\"up\": true" && break; sleep 4; done; ifstatus wan6_4 | grep -E "\"up\"|\"l3_device\"|\"proto\""; dmesg | tail -20'
#    wan6_4 usually comes up in 16-25 s; wait up to ~2 min before calling it a failure.
```

Functional test: real IPv4 traffic for **at least 15–30 min** (speedtest / download / ping) while
monitoring `logread -f` and `dmesg -T | tail`. On the 25.12.7 / r10 staged run,
`20-nat46-singlepass` was intentionally absent during the soak, so the fastpath binding was
enabled manually via `/proc/net/nat46/control` and gated with
`grep -q '# fastpath wan map-wan6_4 eth1.101'` (~24 min of real PIA/WireGuard
traffic — download/HTTPS — 0 warnings). `scripts/staged-test.sh` automates the module sequence
and is kmodloader-aware (the form in steps 0/3 below): it takes the custom module from
`SRC_MODULE` (default `/root/nat46-backup/nat46.patched.ko`), stages it to
`/tmp/modules/<kver>/nat46-custom.ko` (`MOD_NAME`), loads with
`LD_LIBRARY_PATH=/tmp insmod nat46-custom`, verifies sha256 (`EXPECTED_SHA256=`) and embedded
vermagic **before touching anything**, touches only `wan6` (never `wan6_4`), and rolls back by
module state. A normally-booted router has nat46 autoloaded (`33-nat46`); the script records
that as `LOADED=stock` (expected starting point, not an error — `lsmod` cannot distinguish
stock from a previously staged custom build) and unloads/swaps it in step 2 like the manual
sequence; if `rmmod` fails there, nothing was swapped and rollback only does `ifup wan6`.
From `custom` it unloads and reloads the on-disk module by name (`insmod nat46`); reboot only
with `ALLOW_REBOOT=1` and only when stock could not be restored. `DRY_RUN=1` is **not** a plan
printer: it runs only the pre-flight sha256/vermagic checks on `SRC_MODULE` and exits with
"DRY RUN: checks passed, no changes made" (no sequence is printed or executed).

### 3.2 Why a crash in this phase does not need a reflash

* The custom `.ko` is in `/tmp` (tmpfs): it disappears on reboot.
* `/lib/modules/6.12.122/nat46.ko` (stock, or the persistent custom kmod on an already
  upgraded device) was never touched.
* `/etc/modules.d/33-nat46` names `nat46`, which resolves to the stock file at boot.
* Therefore: panic → automatic reboot after 3 s (`kernel.panic=3`) → `kmodloader` reloads stock →
  SSH available. **No flashing.**

### 3.3 Immediate rollback from the staged test

Preferred (safe): `ssh router reboot` → the module on disk is back at boot. On a device that
never had a custom package installed that is stock; on a device already carrying a persistent
custom kmod it is *that* kmod, so check `dmesg | grep "nat46: module (version"` after the reboot.

Without a reboot (if the session must be kept):

```sh
ssh router 'ifdown wan6; sleep 1; echo del map-wan6_4 > /proc/net/nat46/control 2>/dev/null; rmmod nat46; insmod nat46; ifup wan6'
#    Only `wan6` is touched (never the dynamic `wan6_4`); `insmod nat46` loads
#    /lib/modules/6.12.122/nat46.ko **by name** — a path argument
#    (`insmod /lib/modules/.../nat46.ko`) does not work under 25.12.7 kmodloader;
#    wan6 recreates wan6_4, no `ifup wan6_4`.
```

**Keep in mind:** `rmmod` with an active device may fail or leave dependent references; always bring
the interface down first. `lsmod` shows refcount 0 but `map-wan6_4` is created dynamically through
`/proc`: do not rely on the refcount alone. If `ifdown wan6` is not enough, delete the device with
`echo del ... > /proc/net/nat46/control`.

---

## 4. Level 2 — permanent install with `apk`

### 4.1 Go / no-go before `apk add`

* The custom package must be named **`kmod-nat46`** and declare the **same kernel dependency**
  `kernel=6.12.122~d8fec27422a1f85c9ef6749beff86102-r1`. Check with
  `apk info /root/nat46-backup/kmod-nat46-custom.apk` (or dump `.PKGINFO`).
* It must contain the same three paths (`etc/modules.d/33-nat46`, `lib/modules/6.12.122/nat46.ko`,
  `lib/apk/packages/kmod-nat46.list`). A different name overriding the same files makes apk report a
  conflict → `--force-overwrite` would be a **no-go** until understood.
* `modinfo` of the `.ko` inside the apk must show exactly the stock vermagic. `CONFIG_MODVERSIONS`
  is not a reliable safety net here: a kmod with a different vermagic can pass apk and still not load
  ([ forum thread](https://forum.openwrt.org/t/snapshot-apk-apk-upgrade-installs-kmods-that-do-not-match-the-running-kernel/255326)).
* The staged test (§3) must have succeeded with real traffic.

### 4.2 Installation

```sh
# From the workstation (with internet, BEFORE installing):
scp kmod-nat46-custom.apk router:/root/nat46-backup/kmod-nat46-custom.apk

# On the router
ssh router 'cp /etc/apk/world /root/nat46-backup/apk.world.pre-nat46; sync'
ssh router 'apk add --no-network --allow-untrusted /root/nat46-backup/kmod-nat46-custom.apk'
ssh router 'apk info kmod-nat46 | head -8; apk info -L kmod-nat46; sha256sum /lib/modules/6.12.122/nat46.ko'
ssh router 'sync; reboot'   # the in-memory module stays old until reboot/unload
```

Notes:

* Files land in the persistent overlay upperdir: file-level rollback is possible and fast.
* `apk add` of a local file adds a hash identity pin in `/etc/apk/world` for non-repository
  packages — another reason to keep the backup copy (r10 created
  `kmod-nat46><Q1e7wwxeVW/ig2CRKT1VK77cCtLrM=`). Do **not** copy the old 25.12.6 `world` back
  after the upgrade: sysupgrade/ImageBuilder recreates it with `kernel=6.12.122~d8fec274…-r1`.
* On 2026-12-22 the r10 persistence step used `apk add --no-network --allow-untrusted --no-cache`
  from `/root/backup-flint/`, verified version/vermagic/hash/pin, and only then installed
  `/etc/hotplug.d/iface/20-nat46-singlepass` (755) and rebooted.
* `kmod-nat46` is required by `map-7`: **never** `apk del kmod-nat46`.
* After reboot verify: `lsmod | grep nat46`, `ifstatus wan6_4`, `cat /proc/net/nat46/control` and real
  traffic.

---

## 5. Rollback on LAN without internet — numbered steps

Everything is done via `ssh router`; if SSH does not answer, use a direct cable from the workstation
to a LAN port with a static address such as `192.168.1.2/24` (see §7).

### R1 — file-level + reboot (**recommended**, ~30–60 s)

1. Verify the stock 25.12.7 backup first (on the 2026-12-22 device it was saved by the
   staged-test step as `/root/backup-flint/nat46.ko.stock-6.12.122`):
   ```sh
   ssh router 'ls -l /root/backup-flint/nat46.ko.stock-6.12.122; sha256sum /root/backup-flint/nat46.ko.stock-6.12.122'
   # must print 07c0393d7281b8a81956881e656d5908b0172c2537de08ba191a3f4c36f35af9
   ```
   The 25.12.6 stock hash `bcf5e039…3dee6` and r9 `.ko` are **not** loadable on 6.12.122.
2. Replace the boot-time module:
   ```sh
   ssh router 'cp -f /root/backup-flint/nat46.ko.stock-6.12.122 /lib/modules/6.12.122/nat46.ko && sha256sum /lib/modules/6.12.122/nat46.ko && sync'
   ```
3. Reboot (needed to reload the module in memory):
   ```sh
   ssh router 'reboot'
   ```
4. After ~60 s verify:
   ```sh
   ssh router 'uname -a; modinfo nat46 | grep vermagic; lsmod | grep nat46; ifstatus wan6_4 | grep -E "\"up\"|\"l3_device\""'
   ```
   Note: `apk info` will still report "custom" until the stock package is reinstalled (R2), but the
   **boot behaviour is already stock**.

### R1b — file-level without reboot (faster, more delicate)

```sh
ssh router 'ifdown wan6; sleep 1; echo del map-wan6_4 > /proc/net/nat46/control 2>/dev/null; rmmod nat46; insmod nat46; ifup wan6'
#    kmodloader loads by NAME (see §3.3): `insmod nat46`, not a filesystem path;
#    only `wan6` is bounced (it recreates the dynamic `wan6_4`) — never
#    `ifdown/ifup wan6_4`. Prefer staged-test.sh's state-aware rollback (§3.3)
#    or a reboot (R1) over hand-rolling this sequence.
```

### R2 — reinstall the stock package from a local file (~1 min + reboot)

```sh
# stock 25.12.7: kmod-nat46-6.12.122.2026.12.14~14efd846-r1.apk
# (sha256 98e03e7976f10bc709a160b15b62b294cd4b96f037e7af0f264168aa670147fd)
ssh router 'ls -l /root/backup-flint/kmod-nat46-6.12.122.2026.12.14~14efd846-r1-stock.apk'
ssh router 'apk add --no-network --allow-untrusted --force-reinstall /root/backup-flint/kmod-nat46-6.12.122.2026.12.14~14efd846-r1-stock.apk'
ssh router 'apk info kmod-nat46 | head -5; sha256sum /lib/modules/6.12.122/nat46.ko; sync; reboot'
```

If downgrading to the historical 25.12.6 / r9 setup is needed, use the offline 25.12.6
recovery bundle/image rather than mixing 6.12.112 modules with the 6.12.122 kernel.

On apk 3.0.5 there is no `--allow-downgrade`; use `--force-reinstall`. If apk still refuses the
lower version, apply R1 (sufficient for boot) and fix the apk database when internet returns. If the
custom package left different files, add `--force-overwrite` and then check `apk info -L kmod-nat46`.

**Honest timings:** file copy < 1 s; reboot plus MAP-T recovery 30–60 s (DHCPv6/PD can take 1–2 min);
local `apk add` 2–5 s; U-Boot reflash 2.5–3 min plus boot (~3–4 min total).

---

## 6. Bootloop, panic and recovery

### 6.1 What happens on a panic

* `kernel.panic=3` → reboot 3 s later; `panic_on_oops=1` turns an oops into a panic.
* `/dev/watchdog` + `watchdogd` in `procd`: if the kernel hangs without a panic, the watchdog can
  reset it. `procd` restarts services but cannot repair a broken kernel module.

**Scenario A — panic in module init (low probability).** Upstream `nat46_init()` only calls
`register_pernet_subsys()` and creates `/proc/net/nat46/control`; the datapath is not running at
boot. A bug here would require a patch touching init. But init happens in `S10boot`, before
`S19dropbear`: in a bootloop **SSH never comes up**. Failsafe or U-Boot is needed.

**Scenario B — panic only under traffic (more plausible).** The bug is in the datapath, which starts
only after `wan6_4` is configured. Boot completes, dropbear is active → SSH is reachable between
reboots. Practical mitigation: **unplug the WAN/ONT cable** so MAP-T gets no traffic, then enter SSH
and apply R1/R2. No reflash needed.

### 6.2 OpenWrt failsafe — procedure and uncertainties

Generic procedure (OpenWrt wiki + `lib/preinit/` of v25.12.6; not re-verified on 25.12.7):

1. Workstation with static `192.168.1.2/24`, cable to a LAN port (use LAN2–5; LAN1 is "special" and
   reports are contradictory).
2. Power off the router; power it on and press Reset when the LED enters the fast preinit blink
   (window ~2 s; several users report ~15–20 s after power-on — [thread](https://forum.openwrt.org/t/gl-inet-flint-2-gl-mt6000-discussions/173524)).
3. Login: **SSH only**, no LuCI, root without password, random host key:
   ```sh
   ssh -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no root@192.168.1.1
   ```
4. Replacing the module from failsafe (standard procedure, **not proven on this unit**): the
   persistent overlay is not mounted yet (`run_failsafe_hook` is registered before `do_mount_root`):
   ```sh
   mount_root
   cp -f /root/backup-flint/nat46.ko.stock-6.12.122 /lib/modules/6.12.122/nat46.ko
   sha256sum /lib/modules/6.12.122/nat46.ko
   sync
   reboot -f
   ```
   If `mount_root` is unavailable, alternative: `mount /dev/loop0 /overlay` and verify that writes
   to `/lib/modules/...` land in `/overlay/upper`.

**Important uncertainty:** [OpenWrt issue #17982](https://github.com/openwrt/openwrt/issues/17982)
— "GL.iNet GL-MT6000 does not enter failsafe with button press" — is still open (updated
2026-10-06), with both success and failure reports. **Do not count on failsafe as the only plan.**

### 6.3 U-Boot web recovery (floor plan) — NOT a factory reset

Documented by GL.iNet ([debrick](https://docs.gl-inet.com/router/en/4/faq/debrick/)):

1. Download first, on the workstation:
   `openwrt-25.12.7-mediatek-filogic-glinet_gl-mt6000-squashfs-sysupgrade.bin`, SHA256
   `2180274ef7b12005883142f2771b8d6db4e2fcfbe283b9c6af97534e30dd2d5e` (10.6 MB),
   from the [official directory](https://downloads.openwrt.org/releases/25.12.7/targets/mediatek/filogic/).
   **Use sysupgrade, not factory.bin.** (For the historical 25.12.6 recovery image, SHA256
   `a25a05977027deae000b10b025b75ed3e9c12a4b7d42ae57e8d5a8a01949365810350`,
   see the offline recovery bundle.)
2. Workstation with static `192.168.1.2/24`, cable to LAN2/3/4 (not LAN1), VPN disabled.
3. Power off; hold Reset while powering on; release when the blue LED blinks 6 times and turns
   steady white.
4. Browser to `http://192.168.1.1` (HTTP, not HTTPS); verify the displayed MD5/SHA before updating.
5. Upload the sysupgrade image, click Update, **wait at least 2.5–3 min without removing power**;
   the router reboots by itself.
6. Configuration is lost: restore from a `sysupgrade -b` archive and the saved backups.

There are real reports of `UPDATE FAILED` from the U-Boot UI on this board after flashing official
OpenWrt images (possible GPT corruption) — [thread](https://forum.gl-inet.com/t/gl-mt6000-flint-2-update-failed-in-u-boot-web-ui-after-flashing-official-openwrt-same-symptom-as-thread-69958/70594).
It is a last resort, not a routine step.

**When reflash is NOT needed:** module staged in `/tmp`, R1/R2 file-level rollback, panic under
traffic with SSH returning, working failsafe.
**When it IS needed:** init panic bootloop with unreachable failsafe; corrupted overlay/GPT; boot
image replaced by an incompatible file.

---

## 7. Mandatory pre-install checklist / go-no-go

1. **System backup**: `ssh router 'sysupgrade -b /root/nat46-backup/sysupgrade-before-nat46.tar.gz'`
   and copy the archive to the workstation (`scp router:/root/nat46-backup/... ./`).
2. **Snapshot** and copy of `/etc/apk/world`: `ssh router 'cp /etc/apk/world /root/nat46-backup/apk.world.pre-nat46'`.
   `scripts/check-snapshot.sh` is now **assertive** (exits non-zero on any failure; 2 on ssh
   failure): module file sha256 (on-disk `/lib/modules/<kver>/nat46.ko`, *not* a tmpfs-staged
   module — pass `EXPECTED_SHA256=<custom>`/`$1` after a persistent install), loaded +
   vermagic, complete fw4 fragment, `rx-gro-list off` on `GRO_DEVS` (default `eth1`; `""`
   skips), and the single-pass binding via the `# fastpath wan …`/`# fastpath none` line in
   `/proc/net/nat46/control` (r10 prints that line, so no `SKIP_BINDING=1` is needed;
   reserve `SKIP_BINDING=1` for kernels without the line, e.g. stock).
3. **Stock `.ko`** (before installing r10, from the first boot of the 25.12.7 custom image):
   `ssh router 'cp /lib/modules/6.12.122/nat46.ko /root/backup-flint/nat46.ko.stock-6.12.122; sha256sum /root/backup-flint/nat46.ko.stock-6.12.122'`
   → must be `07c0393d…35af9`; also copy it to the workstation.
4. **Stock `.apk`**: `kmod-nat46-6.12.122.2026.12.14~14efd846-r1-stock.apk` (sha
   `98e03e79…47fd`) from the 25.12.7 kmods feed and copy to both sides.
5. **Recovery image**: official 25.12.7 sysupgrade (SHA256 `2180274e…d2d5e`) on the workstation
   and, ideally, in `/root/backup-flint/`.
6. **Compatibility check of the custom build**: vermagic `6.12.122 SMP mod_unload aarch64`,
   `depends: nf_defrag_ipv6`, `.PKGINFO` kernel dependency `6.12.122~d8fec274…`, and
   `/lib/modules/6.12.122/nat46.ko` sha `95da4fc3…96b3` for r10.
7. **Physical access**: stay near the router with the Reset button reachable. Serial/UART if
   available (on this board it requires soldering: optional, not mandatory).
8. **Plan B LAN**: cable to LAN2/3/4, static `192.168.1.2/24`, no VPN on the workstation for the
   U-Boot UI.
9. **Gate**: proceed with `apk add` **only after** a staged test lasting ≥15–30 min with real MAP-T
   traffic and no errors in `dmesg`/`logread`.

| Criterion | GO | NO-GO |
|---|---|---|
| Vermagic / kernel dependency | identical to stock | different, or requires `--force-depends` |
| Backups (`.ko`, `.apk`, sysupgrade) | present on router **and** workstation | any one missing |
| Staged test | succeeded with traffic | errors, oops, interface down |
| Physical access + Plan B cable | available | absent |
| Package name / files | `kmod-nat46`, same paths | requires unexplained `--force-overwrite` |

---

## 8. Never do this

* **Never** `insmod`/`rmmod` hot without first bringing down `wan6` (which tears down the dynamic `wan6_4`) and deleting the MAP device.
* **Never** use `rmmod -f`: if the module is in use, stop and inspect `/proc/net/nat46/control`.
* **Never** overwrite `/lib/modules/6.12.122/nat46.ko` before the staged test succeeds: you lose the
  safe-boot guarantee provided by `/tmp`.
* **Never** run `apk upgrade` or install other kmods while a custom kmod is present: the kernel pin
  and per-vermagic feeds can create a mismatch ([issue #16808](https://github.com/openwrt/openwrt/issues/16808)).
* **Never** `apk del kmod-nat46`: `map-7` depends on it.
* **Never** use `factory.bin` in the U-Boot UI, and do not confuse U-Boot recovery with a factory
  reset: the first flashes an image, the second erases the configuration.

---

## 9. Sources

* Read-only inspections of the target, 2026-12-10 (historical 25.12.6 snapshot in §1) and
  the 25.12.7 / r10 upgrade + validation on 2026-12-22 (current facts in §1, plus
  `docs/BUILD.md` and `docs/BENCHMARKS.md`).
* [OpenWrt nat46 Makefile (AutoLoad 33)](https://git.openwrt.org/openwrt/openwrt/tree/?path=package%2Fkernel%2Fnat46%2FMakefile)
  and [nat46-module.c](https://raw.githubusercontent.com/ayourtch/nat46/master/nat46/modules/nat46-module.c).
* [OpenWrt v25.12.6 preinit scripts](https://github.com/openwrt/openwrt/tree/v25.12.6/package/base-files/files/lib/preinit).
* [OpenWrt issue #17982 — failsafe on GL-MT6000](https://github.com/openwrt/openwrt/issues/17982).
* [GL.iNet debrick / U-Boot web recovery](https://docs.gl-inet.com/router/en/4/faq/debrick/).
* [OpenWrt 25.12.7 mediatek/filogic files and hashes](https://downloads.openwrt.org/releases/25.12.7/targets/mediatek/filogic/)
  and [OpenWrt 25.12.6 mediatek/filogic files and hashes (historical)](https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic/).
* [Forum: apk/kmod vermagic mismatch](https://forum.openwrt.org/t/snapshot-apk-apk-upgrade-installs-kmods-that-do-not-match-the-running-kernel/255326),
  [apk force-reinstall](https://forum.openwrt.org/t/apk-equivalent-to-opkg-force-reinstall-apk-fix-is-not-working/221065),
  [kmod dependency FAQ](https://openwrt.org/faq/cannot_satisfy_dependencies).
