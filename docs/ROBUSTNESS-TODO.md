# Robustness TODO — single-pass fastpath (patch 006 / P5)

Open robustness tests for the single-pass download fastpath. None of
the items below has been run yet; they are listed here so that the
staged validation reported in [SINGLE-PASS.md](SINGLE-PASS.md) (clean
bind/unbind, traffic/DNS/DF-ping, ICMP time-exceeded traceroute,
upload fallback, 12 bind/unbind cycles under parallel downloads,
DHCPv6 restore, boot-time hotplug binding) is not mistaken for full
robustness coverage. Status for every item is **to do**.

Update 2026-12-13: the branch now includes upstream master `bcbd3e3` (merge
`b750caa`: parser bounds, `is_nat46` OOB guard, ICMPv6 minimum-length checks,
`CAP_NET_ADMIN` on `/proc` writes). On a GL-MT6000 the merged module ran a
20 min soak with repeated module swaps and binding cycles at line rate with
0 warnings; items 2 (30–60 min soak), 4 (ICMPv6 errors) and 5 (fragments) are
still open, so the table below stands unchanged.

**Update for branch `fix/nat46-robustness` (uncommitted):** a set of
robustness fixes has been implemented in the worktree (kernel + scripts +
tests/harness + CI) with local/SDK-level evidence only. **None of the items
in the table below is thereby done**: every row still requires a hardware
run, now with the branch build. The "Fixes implemented in the branch" section
at the end of this file lists what changed and what remains to verify; do
not read any of it as a completed hardware test.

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
| 3 | Operation with RPS active (`rps_cpus != 0`) | The validated deployment ran with `rps_cpus = 0` (synchronous reinjection). With RPS enabled `netif_receive_skb()` may queue to the backlog on another CPU; verify that path (skb pointing at the MAP device with no extra device hold) and bind/unbind under traffic | With RPS masks set on the underlay queues: traffic and the item-2 bind/unbind-under-traffic cycles stay clean — no use-after-free, oops or lost traffic in `dmesg`/`nstat`; unbinding under load does not wedge the device | To do |
| 4 | ICMPv6 errors carrying an inner packet | Verify ICMPv6 error translation (e.g. Packet Too Big / time exceeded quoting a MAP-domain packet) stays entirely on the fallback and is translated correctly there | An ICMPv6 error generated for MAP-domain traffic is delivered with a correctly translated inner packet (spot-check addresses/checksums and, for PTB, the PMTU value); no corruption, no `WARNING`/`Oops`; traceroute-style probing keeps working | To do |
| 5 | Fragment verification (IPv4 and IPv6) | Characterise fragment behaviour with the fastpath: reassemblable IPv6 fragments arrive post-defrag and may be handled; residual fragments fall back per-fragment. Fragmented ICMP was already broken on stock (see README) — this item verifies *no change*, it does not require fixing fragments | Fragmented traffic behaves identically bound vs unbound and identically to stock; any failure mode found is the documented pre-existing one, not a new fastpath regression; no corruption or oops | To do |
| 6 | End-to-end DNAT/port-forward and MAC/DNS block validation | Regression-check the fw4 semantics the fastpath must preserve: DNAT port-forwards (IPv4 giro after reinjection), per-MAC LAN blocks (upload-side FORWARD, untouched by this download-only patch) and DNS anti-bypass rules | Forwarded services reachable as in item 1; a blocked-MAC host cannot reach the Internet in either direction; a LAN client querying an external/DoT resolver is redirected or blocked exactly as without the binding; router native IPv6 services unaffected | To do |
| 7 | Test with IPv6 re-enabled on the LAN (if applicable) | Confirm native IPv6 on the LAN is untouched by the hook (out-of-MAP-domain traffic must fall back) when LAN IPv6 is turned on | LAN IPv6 clients get working native IPv6 (addressing/DHCPv6-PD/RA as configured) with the binding active; MAP-domain IPv4 download still works; no `WARNING`/`Oops` | To do |

Notes:

* Item 1 covers only the WAN-side DNAT path; item 6 is the broader
  firewall regression (blocks and DNS policy) on both directions.
* Item 3 is the one case where a future configuration change (enabling
  RPS) moves reinjection to a different CPU; until it is run, RPS
  should stay off on the bound underlay.
* Item 5's pass criterion is deliberately "identical to stock": the
  fragment limitation predates this patch series.
* The upstream robustness fixes (rule-parser bounds `927d60f`, ICMPv6
  heap-overflow checks `7314a17`/`f2bb2eb`, `CAP_NET_ADMIN` on `/proc`
  writes `bcbd3e3`, `is_nat46` OOB guard `795210f`) are now in this
  branch (merge `b750caa`, `docs/UPSTREAM-SYNC.md`). Still to redo on
  hardware with the merged build: the 20–30 min soak with bind/unbind
  (item 2) and the ICMPv6-error test (item 4).

## Fixes implemented in the branch (local evidence only — hardware still owed)

These are implemented in the `fix/nat46-robustness` worktree (uncommitted).
Evidence is cross-builds in scratch copies, userspace models, script dry-runs
and fake-device tests — **no router load, no KVM run yet**. Each bullet names
what still has to be verified on hardware before it can be called done.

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
| `/proc` status & errors | `# fastpath wan <MAPDEV> <UNDERLAY>` / `# fastpath none` lines printed; failed `wan`/`nowan`/`remove` writes now fail the `write(2)` | `check-snapshot.sh` assertion against the branch kernel on the router (TODO gate below) |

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
  touching anything, state-aware rollback (no blind reboot). It handles the
  normal starting point correctly: an autoloaded nat46 is recorded as
  `LOADED=stock` (expected, logged as INFO) and unloaded/swapped in step 2 —
  it does **not** refuse to run when nat46 is already loaded. `DRY_RUN=1` only
  runs the pre-flight checks and exits. Still to verify: a full staged run of
  a branch build (this is the gate for any hardware claim).
* `check-snapshot.sh`: assertive (non-zero exit; 2 on ssh failure), env-style
  parameter passing, `# fastpath …` binding assertion, `GRO_DEVS` default
  `eth1` (`""` skips), on-disk module sha (not a staged tmpfs module).
  Still to verify: against the branch kernel it should pass with
  `SKIP_BINDING` unset; against `-r8`/stock it must be run with
  `SKIP_BINDING=1`.
* `bench*.sh` / `parse-core-s.py`: original exit codes preserved through the
  cleanup traps, curl `--max-time`, measured bytes/durations, explicit
  wire vs payload(`×1.046`, unverified estimate) output. No new numbers are
  claimed by the branch.
* `build-patched.sh`: `MODE=fork|local|legacy` (`local` maps the snapshot to
  `file:///work/local-src/nat46` inside the container and refuses if it is not
  under `$WORK`), `OUTDIR=$WORK/artifacts/$MODE` is removed/recreated before
  the build, both `nat46.ko` and the `.apk` are required, and the vermagic is
  checked (missing `.ko` fails). Still unproven end to end: no real SDK build
  of the branch has succeeded yet — treat a branch build as unproven until one does.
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
It is **installed** as `kmod-nat46 r6`. Its robustness cases must be
added to the list above before the build is declared official: GSO
aggregates under bind/unbind, GSO with ECN, GSO through
DNAT/port-forward, GSO at the MSS boundary and GSO with RPS enabled.
