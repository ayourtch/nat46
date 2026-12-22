# Robustness TODO — single-pass fastpath (patch 006 / P5)

Open robustness tests for the single-pass download fastpath. The table
items below are still **to do**; they are listed here so that the staged
validation reported in [SINGLE-PASS.md](SINGLE-PASS.md) (clean bind/unbind,
traffic/DNS/DF-ping, ICMP time-exceeded traceroute, upload fallback,
12 bind/unbind cycles under parallel downloads, DHCPv6 restore, boot-time
hotplug binding) and the **2026-12-22 live r9 / r10 runs** (below) are not
mistaken for full robustness coverage.

Update 2026-12-13: upstream master `bcbd3e3` was merged (parser bounds,
`is_nat46` OOB guard, ICMPv6 minimum-length checks, `CAP_NET_ADMIN` on `/proc`
writes); items 2 (30-60 min soak), 4 (ICMPv6 errors) and 5 (fragments) remain open.

**Live validation 2026-12-22 (current r10, GL-MT6000, OpenWrt `25.12.7 r33553-be3d18fc70`
/ kernel `6.12.122`, MAP-T Sky Italy):** the router was upgraded with an ImageBuilder
custom 25.12.7 image (patch files already in the rootfs, stock
`kmod-nat46-6.12.122.2026.12.14~14efd846-r1` at first boot). The r10 module
(`kmod-nat46-6.12.122.2026.12.22~9cf26317-r10`, apk sha
`500b5e170d41ee170f0b4da5ab5a2b2180197b37e45ecfc893d8155a35bad80b`,
`/lib/modules/6.12.122/nat46.ko` 65736 B sha
`95da4fc324e33e8507d90b4f97ab6df8b9df5b405a2166532679de8bc3a096b3`,
`vermagic 6.12.122 SMP mod_unload aarch64`) was **staged in RAM** from
`/tmp/modules/6.12.122/nat46-test.ko` via `LD_LIBRARY_PATH=/tmp insmod nat46-test`
(`ifdown wan6`, never `wan6_4`; `rmmod nat46` without `-f`; tmpfs file deleted
immediately). After `ifup wan6`, single-pass was enabled manually and gated on
`# fastpath wan map-wan6_4 eth1.101`; **~24 min soak (14:08:31 → 14:32:26)** with real
traffic PIA/WireGuard (download/HTTPS) passed with `warn=0`, MAP-T and flowtable
stable, no `BUG`/`WARNING`/`Oops`. Then `apk add --no-network` of r10 +
`/etc/hotplug.d/iface/20-nat46-singlepass` + reboot; post-reboot final check
confirmed r10 persistent, `kmod-nat46><Q1e7wwxeVW/ig2CRKT1VK77cCtLrM=` pin,
`# fastpath wan map-wan6_4 eth1.101`, MAP-T/route CE, 2 flowtables
(`ft` + `ft46`), `rps_cpus=e`, `rx-gro-list off`, `flow_offloading=1/1` with
patched fw4, SQM cake 285 Mbit, AGH/Tailscale/LuCI, 0 warnings. `dmesg` reported
`nat46: module (version 9cf26317…c926) loaded.` Absolute benchmark on 25.12.7 /
r10 (SQM ON): 8-stream download 6.94 ± 0.17 core-s/GB wire @ 965.41 ± 4.07 Mbps
— parity with r9 — see `docs/BENCHMARKS.md`. No IPv6 test from the PC
(`disable_ipv6=1`).

**Historical live validation 2026-12-22 (r9, GL-MT6000, OpenWrt 25.12.6 /
kernel 6.12.112, MAP-T Sky Italy):** volatile swap from `/tmp` succeeded; a
staged-test run that failed on an early ping rolled back automatically and
correctly, after which the `f73c375` ping-retry fix was made;
permanent install via `apk` (`kmod-nat46-6.12.112.2026.12.22~9cf26317-r9`);
netifd `config`/`insert` without errors or unknown-command; `/proc/net/nat46/control`
exposes `# fastpath wan map-wan6_4 eth1.101` / `# fastpath none`; errors propagate
(wrong-underlay `wan` rc 1 preserving the binding, unknown command rc 1, removing a
non-existent device rc 1 with no crash, `nowan` idempotent rc 0); ping 1.1.1.1 and
HTTPS download OK; no `BUG`/`WARNING`/`Oops`; `scripts/check-snapshot.sh` PASS
(it runs without `SKIP_BINDING=1` on r9 — the `# fastpath` line is present);
paired benchmark + SQM A/B in `docs/BENCHMARKS.md`.

**Branch `fix/nat46-robustness`:** the fixes are committed (`22a3d4e` review fixes,
`5f41cdc` `/proc` parser, `f73c375` staged-test ping retry) and both the historical r9
and the current r10 build use that branch's module sources (snapshot `9cf26317`,
no code change for 25.12.7). **None of the table items below is thereby done** —
local-destination exclusion, `-EBUSY` / rename lifecycle, external port-forward,
long 30–60 min soak with bind/unbind, controlled RPS variation, ICMPv6 errors,
fragments, IPv6-on-LAN and DNAT/MAC/DNS end-to-end are still owed, plus KVM/QEMU
(no `/dev/kvm`/QEMU on the build host). The ~24 min r10 soak exercised real traffic
PIA/WireGuard (download/HTTPS) with `rps_cpus=e` but no periodic `wan`/`nowan` cycles.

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
| 3 | Operation with RPS active (`rps_cpus != 0`), controlled variation | The historical validation ran with `rps_cpus = 0` (synchronous reinjection); the 2026-12-22 r10 soak/benchmark ran with `rps_cpus=e` under real traffic but without controlled RPS toggling or bind/unbind cycles. With RPS enabled `netif_receive_skb()` may queue to the backlog on another CPU; verify that path (skb pointing at the MAP device with no extra device hold) and bind/unbind under traffic | With RPS masks set on the underlay queues: traffic and the item-2 bind/unbind-under-traffic cycles stay clean — no use-after-free, oops or lost traffic in `dmesg`/`nstat`; unbinding under load does not wedge the device | To do |
| 4 | ICMPv6 errors carrying an inner packet | Verify ICMPv6 error translation (e.g. Packet Too Big / time exceeded quoting a MAP-domain packet) stays entirely on the fallback and is translated correctly there | An ICMPv6 error generated for MAP-domain traffic is delivered with a correctly translated inner packet (spot-check addresses/checksums and, for PTB, the PMTU value); no corruption, no `WARNING`/`Oops`; traceroute-style probing keeps working | To do |
| 5 | Fragment verification (IPv4 and IPv6) | Characterise fragment behaviour with the fastpath: reassemblable IPv6 fragments arrive post-defrag and may be handled; residual fragments fall back per-fragment. Fragmented ICMP was already broken on stock (see README) — this item verifies *no change*, it does not require fixing fragments | Fragmented traffic behaves identically bound vs unbound and identically to stock; any failure mode found is the documented pre-existing one, not a new fastpath regression; no corruption or oops | To do |
| 6 | End-to-end DNAT/port-forward and MAC/DNS block validation | Regression-check the fw4 semantics the fastpath must preserve: DNAT port-forwards (IPv4 giro after reinjection), per-MAC LAN blocks (upload-side FORWARD, untouched by this download-only patch) and DNS anti-bypass rules | Forwarded services reachable as in item 1; a blocked-MAC host cannot reach the Internet in either direction; a LAN client querying an external/DoT resolver is redirected or blocked exactly as without the binding; router native IPv6 services unaffected | To do |
| 7 | Test with IPv6 re-enabled on the LAN (if applicable) | Confirm native IPv6 on the LAN is untouched by the hook (out-of-MAP-domain traffic must fall back) when LAN IPv6 is turned on | LAN IPv6 clients get working native IPv6 (addressing/DHCPv6-PD/RA as configured) with the binding active; MAP-domain IPv4 download still works; no `WARNING`/`Oops` | To do |

Notes:

* Item 1 covers only the WAN-side DNAT path; item 6 is the broader
  firewall regression (blocks and DNS policy) on both directions.
* Item 3 is the case where RPS moves reinjection to a different CPU; the
  current deployment has `rps_cpus=e` and ran cleanly for ~24 min in the r10
  soak, but the controlled bind/unbind-under-RPS test is still owed.
* Item 5's pass criterion is deliberately "identical to stock": the
  fragment limitation predates this patch series.
* The upstream robustness fixes (rule-parser bounds `927d60f`, ICMPv6
  heap-overflow checks `7314a17`/`f2bb2eb`, `CAP_NET_ADMIN` on `/proc`
  writes `bcbd3e3`, `is_nat46` OOB guard `795210f`) are now in this
  branch (`docs/UPSTREAM-SYNC.md`). Still to redo on hardware: the
  30-60 min soak with bind/unbind (item 2) and the ICMPv6-error test (item 4);
  the 2026-12-22 live run above is not a substitute for either.

## Fixes implemented in the branch (committed; live-validated 2026-12-22 for the paths exercised)

These are committed on `fix/nat46-robustness` (`22a3d4e`/`5f41cdc`/`f73c375`) and
installed as r9 (25.12.6) and r10 (25.12.7, same module sources). Evidence is
cross-builds, userspace models, script tests and the 2026-12-22 live runs above —
**still no KVM run** (no `/dev/kvm`/QEMU on the host).
Each bullet names what still has to be verified before it can be called fully done.

### Kernel (`nat46/modules/`, workers W1/W2)

| Fix | What changed | Still to verify on hardware / in harness |
|---|---|---|
| IPv4 header linearisation (OOB write) | Whole IPv4 header (`ihl*4`) pulled before the in-place v6 write, incl. after reassembly attempts | Non-linear skb (SG, headlen=20, ihl>5) traffic — needs a real GRO/SG capture run; models only so far |
| Stale `CHECKSUM_COMPLETE` | Dropped (`CHECKSUM_NONE`, `csum=0`) on the in-place/copy/fastpath receive paths before `netif_rx` | Hardware-offload RX paths end to end |
| Computed checksum `0 → 0xffff` (v6→v4) | Normalisation applied to TCP/UDP/outer-ICMP results (never to `PARTIAL` seeds); incoming UDP `0` pass-through (`zero_csum_pass`) kept | A crafted computed-zero packet on the wire |
| GSO eligibility hardening | Full-width `gso_type` (no truncation above bit 15), exact `csum_start` == plain-L4 offset, transport-header repair for `CHECKSUM_UNNECESSARY`, pull TCP header before eligibility, fallback segment unlinking | GSO aggregates with offloads toggled; MSS-boundary aggregates (Patch 007 list below) |
| `csum_not_inet` guard | Compiled only under `CONFIG_IP_SCTP` (fastpath is TCP/UDP-only) | Build with `CONFIG_IP_SCTP=n` (SDK config has it on) |
| Atomic IPv4 ID | `static atomic_t` + `atomic_inc_return()` instead of an unsynchronised counter | Concurrent upload/ICMP-error traffic |
| Inner-ICMP checksum delta | Type/code edit folded into `*ul_sum` in `xlate_payload6_to4`; unknown nested ICMPv6 types labelled `NEXTHDR_NONE` instead of a bogus ICMP | ICMPv6 error translation — TODO item 4 |
| Fastpath local destinations | `ipv6_chk_addr(..., strict=0)` exclusion: traffic to any assigned local IPv6 address (MAP-domain, ULA, gateway) is never stolen/translated | Router-local IPv6 services with binding active (TODO items 6–7). Note on semantics (verified against Linux 6.12 `addrconf.c`): `ipv6_chk_addr()` passes `IFA_F_TENTATIVE` as banned flags, so **tentative/DAD addresses are not reported** — this matches this table. The comment at the call site in `nat46-core.c` claims the opposite ("strict == 0 also counts tentative/temporary locals"); that comment is wrong for 6.12 and the kernel comment, not this behaviour, should be fixed |
| Rule `remove` | Full-string comparison via two-pass allocation (`kvasprintf` idiom) instead of the truncating 200-byte guard that rejected every real rule; errors propagate from the `/proc` writer | `insert` + `remove` of a real production rule via control (harness/KVM) |
| Binding lifecycle | Re-validation under the bind lock (TOCTOU vs unregister closed), one binding per netns (`-EBUSY`), `NETDEV_CHANGENAME` name refresh, unregister notifier cleanup, idempotent `nowan` for a missing device | Concurrent `wan` vs `ip link del` under load; rename of underlay/nat46dev; hotplug `ifdown` after netifd already removed the device; KASAN/lockdep |
| `/proc` status & errors | `# fastpath wan <MAPDEV> <UNDERLAY>` / `# fastpath none` lines printed; failed `wan`/`nowan`/`remove` writes now fail the `write(2)` | Done 2026-12-22: `check-snapshot.sh` PASS on r9 (`SKIP_BINDING` unset); on r10 the `# fastpath wan map-wan6_4 eth1.101` line was verified in the final check |

Residual known edges (documented, not hidden): underlay netns-move can leave
a stale-but-safe binding until `nowan` (no UAF); the in-place rename update
is a benign torn read at worst (fail-closed fallback; KCSAN would flag it).

### Scripts (`scripts/`, worker W3)

* `10-nat46-gro-fraglist`: no blanket default — explicit `DEVS` in
  `/etc/nat46-gro-fraglist.conf` or `NAT46_GRO_DEVS`, else only the hotplug
  `DEVICE`, else refusal (exit 2). Still to verify: cold boot + interface
  bounce with the configured list (GSO-NOTES gate 2).
* `20-nat46-singlepass`: real env-over-file precedence, `/proc` write rc
  checked (failed bind → ERROR + exit 1), exact interface/device match.
  Still to verify: hotplug bind/unbind cycle on the router, including the
  `nowan`-on-missing-device case.
* `staged-test.sh`: kmodloader-aware staging, sha256+vermagic checked before
  touching anything, state-aware rollback (no blind reboot), and (from `f73c375`)
  ping retried after `wait_map_up` while fw4 reloads — the race that previously
  failed a staged run spuriously. It handles the
  normal starting point correctly: an autoloaded nat46 is recorded as
  `LOADED=stock` (expected, logged as INFO) and unloaded/swapped in step 2 —
  it does **not** refuse to run when nat46 is already loaded. `DRY_RUN=1` only
  runs the pre-flight checks and exits. Observed live 2026-12-22: the voluntary
  `/tmp` swap succeeded, and one staged run that failed on an early ping (before
  fw4 finished reloading) rolled back automatically and correctly — that failure
  motivated the `f73c375` retry. On 25.12.7 / r10 the staged RAM load + ~24 min
  real-traffic soak (PIA/WireGuard) + persistent install succeeded (using the offline upgrade bundle's
  staged/soak scripts). Still to verify: a clean full run of **this repo's**
  `scripts/staged-test.sh` with the `f73c375` retry in place on 25.12.7 (not yet
  redone).
* `check-snapshot.sh`: assertive (non-zero exit; 2 on ssh failure), env-style
  parameter passing, `# fastpath …` binding assertion, `GRO_DEVS` default
  `eth1` (`""` skips), on-disk module sha (not a staged tmpfs module).
  Verified 2026-12-22: PASS on the router against r9 (25.12.6) with `SKIP_BINDING`
  unset (previously needed `SKIP_BINDING=1` on the older module without the line);
  for r10 on 25.12.7 pass `EXPECTED_SHA256=95da4fc3…` (current r10 ko) or script arg
  (`KVER` is auto-detected via `uname -r`, override optional); the `# fastpath …`
  binding line itself was verified in the r10 final check. Keep `SKIP_BINDING=1` only
  for stock kernels without the line.
* `bench*.sh` / `parse-core-s.py`: original exit codes preserved through the
  cleanup traps, curl `--max-time`, measured bytes/durations, explicit
  wire vs payload(`×1.046`, unverified estimate) output. No new numbers are
  claimed by the branch.
* `build-patched.sh`: `MODE=fork|local|legacy` (`local` maps the snapshot to
  `file:///work/local-src/nat46` inside the container and refuses if it is not
  under `$WORK`), `OUTDIR=$WORK/artifacts/$MODE` is removed/recreated before
  the build, both `nat46.ko` and the `.apk` are required, and the vermagic is
  checked (missing `.ko` fails). Built and installed for real on 2026-12-22
  (`MODE=local`, r9 on 25.12.6 — see `docs/BUILD.md` §3–§4); r10 was built from
  the same `9cf26317` sources with the 25.12.7 SDK and `PKG_RELEASE:=10` (see
  `docs/BUILD.md`, first section).
* `patch-fw4-ruleset.sh`: verifies the patched fragment, hash-versioned
  backups with rotation, restores only this run's backup on failure.
  `apply-patches.sh`: refuses dirty/non-git targets. `upstream-status.sh`:
  compares `$BRANCH`, cleans its temp worktree on every exit path.

### Tests / harness / CI (worker W4)

* Checksum vectors corrected and split: `basic` is now valid (60784 → 22663)
  and a new `badcsum` case covers the deliberately invalid input
  (60790 → 22669 preserved by P1; see README "Known limits"). The `badcsum`
  expected file is derived from verified arithmetic — **first real KVM run
  still owed** (no `/dev/kvm` in the worker environment).
* KVM harness: minimised read-only 9p share + writable `captured/`-only
  share, host-side integrity manifest re-verified after the run, compressed
  (`.ko.xz/.zst/.gz`) kernel modules decompressed, full environment guard.
  Still to verify: a real KVM run (myinit `/startup.run` fallback, capture
  mount over the read-only share, 900 s timeout adequacy).
* CI (`c-compile.yml`): blocking when the environment guard passes (kernel
  image + module tree + `/dev/kvm` present), warning-skip otherwise — hosted
  ubuntu-latest will normally skip, so CI passing is **not** evidence the
  harness ran. A KVM-capable runner is still needed for real coverage.

## Patch 007 (GSO aggregates) — adopted, tests pending

Patch 007 extends the single-pass hook to classic-GRO TCP superpackets.
It was staged-tested (load from `/tmp`, WAN up, CE route, ping, 0
warnings, path confirmed by the rate-limited `fastpath GSO TCPv6`
debug line). The paired A/B at line rate (same build, binding toggled
every run, 12 pairs, wire-based) is the result that stands: **P5+P6
8.76 vs 9.33 core-s/GB (−6.1 %, 95 % CI ±0.26, t = −4.8)**, while
**P5 alone is +1.2 % (ns)** — i.e. the paired effect is P6's, and P5
alone has no measurable gain (see `SINGLE-PASS.md`/`BENCHMARKS.md`).
At the time it was installed as that build series (historical; the current installed build is r10 on 25.12.7, same sources). Its robustness cases must be
added to the list above before the build is declared official: GSO
aggregates under bind/unbind, GSO with ECN, GSO through
DNAT/port-forward, GSO at the MSS boundary and GSO with RPS enabled.
