# Benchmarks — stock vs patched nat46

All measurements were taken on the same GL-MT6000 with MAP-T (`map-wan6_4`): historical
sections on OpenWrt 25.12.6 / kernel 6.12.112, and the newest section (2026-12-22 r10) on
OpenWrt 25.12.7 / kernel 6.12.122. No benchmark was run from this repository; the raw
samples live outside the repo and are summarised here, and **none of the numbers below is
recomputed by a script in CI** (CI runs the unit/KVM models, not these rigs).

**Wire vs payload — read this first.** Sections are labelled by the byte basis of their
core-s/GB denominator, and the bases are **not interchangeable**: the paired line-rate test
(2026-12-12, P5+P6) is **wire-based** (`eth1` RX byte counters, Ethernet/IP headers included).
The single-flow sections (historical bench3 A/B, GSO evolution, r5 battery) used bytes
transferred by `curl`, so they are **plausibly payload-based** (application bytes); the
original script/raw data are outside this repo, so the exact basis **cannot be verified from
the repo** — treat those rows as payload-based only as the most plausible reading, never
convert them silently. The `x1.046` payload estimate in
`scripts/parse-core-s.py` (payload ≈ wire/1.046) is a **plausible but unverifiable** factor
tied to an assumed header overhead share; it is an estimate, not a measurement, and is
labelled as such wherever it appears.

## Method

* **Traffic generator:** `curl` on a LAN workstation.
  * Download: 4 parallel streams fetching `https://proof.ovh.net/files/10Mb.dat` for a ~15 s window.
  * Upload: 2 parallel streams `POST`ing a 200 MB payload to `https://speed.cloudflare.com/__up`
    (window ~12–17 s, until the payload finished).
* **CPU sampler:** a 1 Hz shell loop on the router reading `date +%s` and `grep '^cpu' /proc/stat`,
  started 2 s before the window and stopped 2 s after it. The target kernel is built with
  `CONFIG_HZ=100`.
* **Metric:** busy jiffies (total − idle − iowait) summed over `cpu0..cpu3`, divided by 100 to obtain
  core-seconds, then divided by the number of GB (decimal) transferred in the window. This is
  `core-s/GB`, the CPU cost per unit of work. Lower is better.
* **A/B (historical runs):** identical script (`bench3.sh`) and router; only the loaded `nat46.ko`
  changed between the two run sets (run A vs run B; see the labelling note below — run A is not a
  verified pure-stock measurement). Each direction was measured in its own window; IPv6 (native
  path) is the control.

## Reported A/B summary

| Flow | Run A throughput | Run B throughput | Run A CPU cost | Run B CPU cost | Δ CPU (B vs A) |
|---|---|---|---|---|---|
| IPv4 download (MAP-T, 4× OVH) | ~470 Mbps | ~559 Mbps | ~23.5 core-s/GB | ~16.7 core-s/GB | **−29 %** |
| IPv4 upload (MAP-T, 2× Cloudflare) | CPU-bound | CPU-bound | ~22.4 core-s/GB | ~14.0 core-s/GB | **−38 %** |
| IPv6 download (native control) | ~604 Mbps | ~582 Mbps | ~0.6 core-s/GB | ~0.7 core-s/GB | unchanged (noise) |
| IPv6 upload (native control) | ~267 Mbps | ~188 Mbps | ~0.7 core-s/GB | ~2.1 core-s/GB | unchanged (short window, noisy) |

The headline CPU figures (~23.5 → ~16.7 and ~22.4 → ~14.0) are the operator's summary for these
two historical run sets. The throughput difference in IPv4 download and the flat IPv6 control are
consistent with a cheaper translated path in run B; the native path does not change between runs.

> **Labelling note (2026-12-12):** run A/run B above (and in the recomputation below) are the
historical `bench3` run sets, collected during the GSO bring-up. The former "stock"/"patched"
labels are withdrawn: the module loaded for run A was **not** a verified pure-stock measurement,
so run A must not be cited as stock. The verified pure-stock baseline is the single-flow stock
row in the GSO evolution section below (18.7 core-s/GB); the numbers in these historical tables
are preserved unchanged.

## Independent recomputation from the raw samples

For transparency, the same raw sample files were reprocessed with a strict cumulative definition
(all four cores, `HZ=100`, busy = total − idle − iowait, windows from the recorded start/end
timestamps, decimal GB). Absolute values differ because "core-s/GB" depends on how busy time is
attributed (peak vs average, iowait handling, exact window edges); the **relative** change is the
durable signal.

| Flow | Run A Mbps | Run B Mbps | Run A core-s/GB | Run B core-s/GB | Relative Δ (B vs A) |
|---|---|---|---|---|---|
| IPv4 download | 469.8 | 559.2 | 26.9 | 19.2 | **−29 %** |
| IPv4 upload | 246.2 | 200.0 | 26.1 | 15.7 | **−40 %** |
| IPv6 download | 604.0 | 581.6 | 0.58 | 0.74 | within noise |
| IPv6 upload | 266.7 | 188.2 | 0.68 | 2.10 | noisy (17 s window) |

Both reductions agree: ≈ −29 % for download and ≈ −38…−40 % for upload (run B vs run A; see the
labelling note above). The upload throughput number dropped in that particular run because the
200 MB payload and the remote endpoint limit the window; CPU per GB still fell sharply between
the two runs, which is the meaningful result within this historical pair.

## GSO evolution — single-flow IPv4 download (P4)

Later runs isolated the GSO patch (004) with a single-flow harness (`singleflow-v4.sh` shape):
one TCP connection (`curl -4`) for a 12 s window from an unthrottled public Ubuntu ISO mirror,
5 runs per configuration, the same 1 Hz `/proc/stat` sampler on the router (2 s pre-roll),
busy time over all cores normalised per decimal GB transferred. Single-flow is deliberate: it
isolates the per-flow datapath cost and maximises GRO aggregation (stable, long aggregates),
whereas multi-stream spreads work over cores via RPS/hash and hides the per-superpacket saving.
IPv4 exercises the MAP-T translation path; native IPv6 does not traverse nat46 and is the control.

On 2026-12-12 the identical harness was also run with the verified pure-stock module loaded
temporarily (`insmod`), with everything else held identical (`packet_steering=2`, `rx-gro-list
off`, the fw4 patch present, offloads off; only the loaded `nat46.ko` changed). The stock row
below is that verified baseline and the reference for the stock → GSO v2 delta.

| Configuration (single TCP IPv4 download, MAP-T 1:1) | Throughput | CPU (mean, % of 1 core) | CPU cost | Δ vs verified stock |
|---|---|---|---|---|
| Stock (verified pure, 2026-12-12) | 407 ± 38 Mbps | 95 % ± 14 % | 18.7 ± 1.5 core-s/GB | — (reference) |
| Baseline P1+P2+P3 (no GSO passthrough) | 722 ± 138 Mbps | 139 % | 15.4 ± 0.7 core-s/GB | −18 % vs stock |
| GSO v1 (patch 004) | 772 ± 92 Mbps | 95 % | 10.0 ± 0.4 core-s/GB | **−47 %** vs stock (−35 % vs P1+P2+P3) |
| GSO v2 (final patch 004) | 686 ± 82 Mbps | 85 % | 10.3 ± 0.9 core-s/GB | **−45 %** vs stock (≈ −33 % vs P1+P2+P3) |

GSO v1 and v2 agree within run-to-run noise; both are ≈ one third cheaper per GB than the
P1+P2+P3 baseline (15.4 → 10.0–10.3 core-s/GB) and clearly cheaper than verified stock
(18.7 → 10.0 core-s/GB for v1, −47 %; 18.7 → 10.3 core-s/GB for v2, −45 %). Stock → GSO v2
throughput rose 407 → 686 Mbps (+69 %) in these runs, but throughput follows the remote server
(see below), so the robust headline remains core-s/GB. Separately, multi-stream IPv4 download
with the GSO patch measured 870 ± 14 Mbps at 99 % of one core (9.1 core-s/GB). Native IPv6 cost
was unchanged where measured. For context, 1 s CPU peaks were: stock 140 % (max 172 %),
P1+P2+P3 197 %, GSO v1 123 %, GSO v2 126 %.

Why the headline is core-s/GB and not Mbps: throughput follows the remote server, peering and
any rate limiting — its spread is ±138 Mbps on a 722 Mbps baseline mean (19 %), so the P1+P2+P3
baseline and GSO throughput ranges overlap and no deterministic speed-up is claimed (the
stock → GSO v2 +69 % Mbps above is an observed run result, not a guaranteed rate). Core-s/GB
divides the CPU work by the bytes actually moved, so a slower server slows numerator and
denominator together; its spread stays small (±1.5 on 18.7 stock, ±0.7 on 15.4 baseline,
±0.4–0.9 on GSO) and both shifts — 18.7 → 10.3 vs stock (−45 %) and 15.4 → ~10.0–10.3 vs
P1+P2+P3 (−35 %/≈−33 %) — sit well outside run-to-run noise. Mean CPU must be read together
with throughput: verified stock draws 95 % ± 14 % of one core to move only 407 Mbps, while
P1+P2+P3 draws 139 % at 722 Mbps, GSO v1 95 % at 772 Mbps and GSO v2 85 % at 686 Mbps — i.e.
about the same absolute CPU as stock at roughly 1.7–1.9× the throughput, and less than the
P1+P2+P3 baseline at comparable throughput. One translation per superpacket replaces one per
segment; it does not merely move work between cores.

The fraglist prerequisite is part of the result, not a footnote. With OpenWrt's default GRO
fraglist on (`rx-gro-list: on`), forwarded aggregates reach nat46 as `FRAGLIST|TCPVx` and are
segmented by `validate_xmit_skb()` before xmit, so patch 004 never translates a superpacket and
the saving collapses to roughly a tenth. With `rx-gro-list off` on the physical RX device,
classic GRO aggregates (`TCPVx[+ECN]`, `CHECKSUM_PARTIAL`) arrive whole and are translated
once — that is the configuration behind the v1/v2 rows above. See `docs/GSO-NOTES.md` and
`scripts/10-nat46-gro-fraglist`.

## Single-pass download — official r5 battery (P5, patch 006) — HISTORICAL, superseded

> **Status of this section:** historical single-flow battery, plausibly payload-based.
> Its headline P5 effect (−13 %, below) is **not confirmed** by the later paired
> wire-based A/B (P5 alone: +1.2 %, ns; P5+P6: −6.1 %). Do not cite −13 % as the P5
> result; the paired section at the end of this file supersedes it. The rows are kept
> unchanged for the record.

This section supersedes the provisional 3-run single-pass row previously reported here. The
numbers below are the official battery run on 2026-12-12 against the definitively installed
build, `kmod-nat46 -r5` (= P1+P2+P3+P4 GSO + single-pass patch 006), with the method
unchanged from the GSO rows above: `singleflow-v4.sh` shape, TCP IPv4 download (`curl -4`)
from an unthrottled public Ubuntu ISO mirror, no rate limiting, 12 s per run, 5 runs per
download configuration, the router `/proc/stat` sampler at 1 Hz, and core-s/GB computed as
busy ticks/100 per (decimal) GB transferred. The environment was held fixed
(`packet_steering=2`, `rx-gro-list off` persistent, the fw4 patch present, offloads off).
Crucially, the ON/OFF A/B was done in the same session on the same r5 module, toggling only
the single-pass binding via `/proc/net/nat46/control` (`wan` / `nowan`): the OFF row is the
identical build with the binding removed, not an older module. The fastpath is download-only
and excludes GSO superpackets by design, so the single-flow rows measure plain-segment
download with the IPv6 giro skipped, while superpackets keep the patch-004 xmit behaviour.

| Configuration | Runs | Throughput | CPU (mean, % of 1 core) | 1 s peak | CPU cost | Δ |
|---|---|---|---|---|---|---|
| Stock, verified pure, single-flow (reference, same harness) | 5 | 407 ± 38 Mbps | 95 % ± 14 % | 140 % (max 172 %) | 18.7 ± 1.5 core-s/GB | — (reference) |
| GSO v2, final patch 004, single-flow (previous session, binding n/a) | 5 | 686 ± 82 Mbps | 85 % | 126 % | 10.3 ± 0.9 core-s/GB | −45 % vs stock |
| r5 single-pass **OFF**, single-flow (same build, binding removed) | 5 | 687 Mbps | 87 % ± 14 % | 131 % (max 162 %) | 10.2 ± 0.9 core-s/GB | −45 % vs stock |
| r5 single-pass **ON**, single-flow (same build, binding on) | 5 | 773 Mbps | 87 % ± 21 % | 121 % (max 143 %) | 8.9 ± 1.1 core-s/GB | −13 % vs OFF (historical, superseded — see below); −52 % vs stock (plausibly payload-based) |
| r5 single-pass ON, multi-stream (4 connections) | 5 | 873 ± 28 Mbps | 101 % ± 11 % | 140 % (max 153 %) | 9.2 ± 0.7 core-s/GB | — |
| r5 upload probe (2 connections, Cloudflare) | 3 | ~260 Mbps | 49–56 % | — | 17–20 core-s/GB | n/a (line-limited, see below) |

In its session the same-build A/B read 8.9 ± 1.1 vs 10.2 ± 0.9 core-s/GB (−13%, toggling
only the binding). **This is no longer the headline:** the paired wire-based test below did
not confirm a P5-only gain, and block-ordered/single-session batteries of this era were later
shown to be confounded by a monotonic time trend (last block always won). The OFF row also agrees within noise with
the earlier GSO v2 row (10.3 ± 0.9 core-s/GB, different session/module), which is the expected
sanity check: with no binding, r5 should cost what patch 004 alone cost. Against verified
stock (18.7 ± 1.5) the ON row is −52 %. Read this with the same discipline as the GSO rows:
throughput follows the remote server, so the 773 vs 687 Mbps ON/OFF difference (and the
873 Mbps multi-stream figure) sit inside cross-configuration server noise and are **not** a
deterministic speed claim; core-s/GB is the robust signal because it normalises CPU work to
the bytes actually moved, even though the ±1.1 / ±0.9 ranges slightly overlap and the mean
CPU is the same 87 % in both arms of the A/B. The upload probe (~260 Mbps, capped by the
~300 Mbps line, 49–56 % of one core, 17–20 core-s/GB varying with the server) shows no
demonstrable upload gain on this line — upload is not accelerated by patch 006 and is
link-limited here (see Caveats). There is no native-IPv6 control row in this battery: IPv6
was disabled on the client's LAN, so no comparable native measurement exists for these runs.
Staged functional checks for this build (clean bind/unbind, traffic/DNS/DF ping, ICMP
time-exceeded traceroute, 12 bind/unbind cycles under 6 parallel downloads with no
warning/oops) are listed in `docs/SINGLE-PASS.md`; the remaining robustness items are in
`docs/ROBUSTNESS-TODO.md`.

## Caveats

* **Old install-time headline, declassified and not reproduced:** a previous build's
  install on 2026-12-13 produced single steady-state values (a "19 -> mid-5 core-s/GB"
  headline and a module-swap parity pair). Re-examining the preserved raw samples with
  today's parser shows the same method/interface/threshold; the 5.57 core-s/GB reading
  is arithmetically real but is a **single 9-window burst after a reboot** (see the
  historical note in the 2026-12-22 section). It was **not reproduced** by the paired
  2026-12-22 runs, so the headline derived from it is **withdrawn** as a baseline.
  SQM (cake on `eth1`) costs about +0.30 core-s/GB today; it was already enabled in
  config from 2026-12-12 22:55 (the 5.57 post-reboot run may have included it, while
  the historical 2×2 runs on 2026-12-12 18:45 were SQM-off — see the historical note),
  and the rest of the gap is unexplained (session/background noise). A single short
  observation is not robust evidence.
  The credible figures are stock 18.7 → P1–P4 10.3 core-s/GB single-flow
  (≈ −45 %, plausibly payload-based) and paired P5+P6 8.76 vs 9.33 (−6.1 %, wire-based).
* **"Line rate" wording:** the paired test's ~880 Mbps aggregate / ~960 Mbps in selected
  windows are rates *observed in intervals above the 500 Mbps selection threshold* on a
  1 Gbps line, not a proof of sustained line rate; and core-s/GB itself varies with the
  achieved rate (smaller GRO aggregates at lower rates cost more per byte).
* **Payload factor:** see the wire-vs-payload note at the top — the 4.6 % (`x1.046`)
  payload estimate is plausible, not verified, and raw data are outside this repo.

* **Different servers/directions:** download used OVH, upload used Cloudflare. Throughput numbers
  depend on remote load, peering, TCP congestion state and Cloudflare rate limiting (429 responses
  were observed in earlier runs). Mbps is therefore **indicative only**.
* **Short windows:** 12–17 s samples give limited statistical power; single-run A/B is not a formal
  benchmark. CPU-s/GB is much more stable than Mbps because it normalises to the work actually done.
* **Control path:** native IPv6 bypasses nat46. Its unchanged cost confirms the measurement setup is
  not simply reporting a general system speed-up.
* **Companion firewall change:** the fw4 template was patched to exclude `map-wan6_4` from the
  flowtable (`iifname != "map-wan6_4" oifname != "map-wan6_4" flow offload @ft;`). This does **not**
  make nat46 faster; it prevents IPv4/MAP-T flows from being learned by the flowtable (offload marks
  on translated traffic went from 2/3 to 0/0) and removes a known mismatch risk. Native IPv6
  hardware offload remained active. The snippet is in `scripts/patch-fw4-ruleset.sh` and the
  anti-revert check in `scripts/check-snapshot.sh`.
* **Pre-existing limitation:** a ping with IPv4 fragments showed 100 % packet loss **identically on
  stock and patched** — a pre-existing behaviour, not a regression introduced by these patches.
* **GRO/GSO and the fraglist discovery:** patch 004 declares minimal GSO features and translates
  eligible TCP superpackets once, but the passthrough only triggers when GRO fraglist is off on
  the physical RX device. OpenWrt enables fraglist GRO by default (local patch
  `600-net-enable-fraglist-GRO-by-default`); with it on, forwarded traffic arrives as
  `FRAGLIST|TCPVx` with the payload in `frag_list`, `net_gso_ok()` fails for the nat46 feature
  mask, and `validate_xmit_skb()` segments before `nat46_netdev_xmit()` — the module then sees
  only single segments and logs neither passthrough nor fallback. `ethtool -K <rx-dev>
  rx-gro-list off` (persisted by `scripts/10-nat46-gro-fraglist`) restores classic GRO
  aggregates that patch 004 translates once. Fraglist superpackets are not translatable in
  place (each `frag_list` member carries its own IP header) and are deliberately not declared.
  The trade-off is real: `rx-gro-list off` also drops the fraglist benefit for other forwarded
  traffic on the same physical device, so the non-MAP impact should be measured before making
  the toggle permanent on a shared device. Full analysis: `docs/GSO-NOTES.md`.
* **Single-pass scope:** patch 006 accelerates download only and only for plain non-GSO
  TCP/UDP in the MAP domain; GSO superpackets, ICMPv6, fragments, out-of-domain and
  router-local traffic fall back to the stock/P4 paths, and upload is unchanged by
  construction (it must translate after SNAT). The 8.9 core-s/GB ON row is therefore a
  download-only result (5 runs, with the same-build OFF A/B at 10.2 ± 0.9 core-s/GB; see the
  P5 section above); the robustness items that could change its interpretation
  (external-source port-forward, soak, RPS, ICMPv6 errors, fragments, end-to-end
  DNAT/MAC/DNS validation, IPv6-on-LAN) are tracked in `docs/ROBUSTNESS-TODO.md`.
* **Line limits:** the test line is 1 Gbps down / 300 Mbps up. Download is server-limited in
  these runs (hence overlapping Mbps ranges, inside the noise between configurations);
  core-s/GB remains the robust metric. Upload is link-limited at ~300 Mbps: in the official
  r5 battery the 2-connection Cloudflare probe measured ~260 Mbps at 49–56 % of one core
  (17–20 core-s/GB over 3 runs, varying with the server), so no upload CPU saving — from GSO
  passthrough or otherwise — can be quantified or claimed on this line, only the mechanism
  (aggregates now crossing the MAP device whole, in both directions by the same eligibility
  rules) is documented. Symmetric links would be needed to measure the upload gain.
* **Scope of the official runs:** download shapes (single-flow ON/OFF A/B plus a 4-stream
  run) and a 2-connection upload probe, TCP bulk only; no native-IPv6 control was measured
  in this battery (IPv6 disabled on the client's LAN). The v4→v6 direction shares the
  eligibility and seed logic but was not benchmarked single-flow; fragments, ICMP errors
  and UDP keep the historical per-segment paths (with the linearisation guards patch 004 adds
  for `NETIF_F_SG`). Bulk throughput runs do not prove DF/PMTU, mixed port-forward or
  offloads-off correctness — those functional gates remain listed in `docs/GSO-NOTES.md`.


## 2026-12-12: paired A/B at line rate (patch 007)

The block-ordered batteries were not conclusive: in every one the last block won, whatever the
variant, because of a monotonic time trend. The valid comparison toggles the fastpath **within
the same build**, every run, alternating the order.

* Traffic: 8 parallel HTTP streams to an Ookla server (`/download?size=2G`), ~880 Mbps aggregate
  and ~960 Mbps in the selected full windows (intervals above the 500 Mbps threshold — an
  observed rate, not a line-rate guarantee); single server, same client.
* Measurement: 1 s sampler on the router (`/proc/stat` + `eth1` rx_bytes); **wire-based**
  core-s/GB (headers included) computed only over the intervals with `eth1` RX > 500 Mbps,
  so no clock alignment is needed. `scripts/parse-core-s.py` additionally prints a payload
  estimate (payload ≈ wire/1.046, hence core-s/GB(payload) = core-s/GB(wire) × 1.046) — an
  unverified estimate, see the note at the top.
* Design: same module, `wan`/`nowan` binding toggled every run, order alternated; 6+6 pairs on
  the 007 build and 6 on the P5-only build.

| Build | ON | OFF | Delta (95 % CI) | t | Effect |
|---|---|---|---|---|---|
| 007 (P5+P6) | 8.76 | 9.33 | -0.57 +- 0.26 | -4.8 | **-6.1 %** |
| P5 only | 9.28 | 9.17 | +0.11 +- 0.25 | +1.1 | +1.2 % (ns) |

For reference, the confounded block runs were: CLI single run per config 12.93 (r4) / 12.43 (r5) /
11.61 (007); 4-stream blocks 11.40 (007) / 11.13 (r5) / 10.67 (r4). The CLI also hit a per-client
rate limit after ~18 tests, which is why the paired 8-stream test is the one used.

Reproduction: `scripts/bench-paired.sh`, `scripts/sampler-v2.sh`, `scripts/parse-core-s.py`.

### Rejected: patch 008 micro bundle

Five per-packet micro-optimisations (per-CPU IP ID; instance resolved once in the wrapper
instead of a second lookup with a nested RCU section; removal of the no-op `skb_dst_drop`;
`hop_limit` instead of a 40-byte `struct ipv6hdr` copy; inline TX counters) were built as
`r7` and tested with a paired **module-swap** A/B (8 streams, ~960 Mbps, 14 pairs):
r7 - r6 = -0.09 core-s/GB (sd 0.76, t = -0.4), i.e. no effect. The first block looked like
-5 %, the second +5 %, so the ranking inverted with time. Not adopted: the per-packet header
cost is already below the session noise, and the remaining cost is per byte. `core-s/GB` also
depends on the achieved throughput (a lower rate means smaller GRO aggregates and more CPU per
byte), so the block means were re-checked with a fixed-rate test (5 streams, `--limit-rate 20M`,
6 pairs, runs at >=750 Mbps only): r7 - r6 = 0.00 +- 0.28 (t = 0). The earlier -5 % / +5 %
blocks were rate and batch artifacts, not a module effect.


## 2026-12-22: paired benchmark on the historical r9 build (25.12.6 / 6.12.112), SQM A/B

Live validation of the r9 build installed permanently on the GL-MT6000 (OpenWrt
25.12.6, kernel 6.12.112, MAP-T Sky Italy; same module sources as the later r10). Method, same shape as the paired rig:
8 parallel HTTPS streams to an Ookla server (`/download?size=2000000000`), 12 s/run,
warmup run discarded, sampler at 1 Hz on the router (`/proc/stat` + `eth1`
rx_bytes), order alternated AB/BA within each pair, core-s/GB computed only over
intervals **> 500 Mbps wire**, reported in **core-s/GB wire**. Payload throughput
was measured **separately** from the `curl` counters (observed wire/payload ratio
~1.089-1.090, e.g. 964.7/885.7 Mbps) — it is *not* wire/1.046; the `x1.046` factor
remains only the legacy, unverified estimate of `scripts/parse-core-s.py` (see the
note at the top). Environment: ft46 flowtable present, `rps_cpus` = `e` (all
cores), `rx-gro-list off`, SQM cake on `eth1` was **ON** (assumed/confirmed by the
restored qdisc) in the final and combined fastpath runs, and toggled in the SQM A/B.

| Test (paired, binding toggled every run) | n pairs | ON | OFF | Delta (95 % CI) | Effect |
|---|---|---|---|---|---|
| Final artefact, SQM ON, fastpath ON vs OFF (pool: 4+4 pairs, two sessions) | 8 | 6.82 | 7.54 | −0.72 ± 0.33 | **−9.5 %** (wire ~965/968 Mbps; payload measured separately ~886/888 Mbps) |
| Combined with the previous same-datapath build, SQM ON (8 + 6 pairs from two builds/sessions) | 14 | 6.88 | 7.71 | −0.82 ± 0.20 | −10.7 % |
| SQM A/B, fastpath ON fixed (SQM ON vs OFF; pool: 6+6 pairs, two sessions) | 12 | SQM ON 6.85 | SQM OFF 6.56 | +0.30 ± 0.22 | **+4.5 % cost of SQM** |
| Fastpath A/B with SQM OFF | 4 | 6.29 | 7.59 | −1.31 ± 0.61 | −17.2 % |

Reading: the fastpath effect is confirmed on the r9 build (−9.5 % final
artefact, −10.7 % combined). Part of the gap to the old single observation is
explained (SQM ~0.30 where applicable — see the historical note below); the
residue is unexplained (session/background noise). These rows are wire-based
and must not be mixed with the plausibly payload-based single-flow rows above.
The 2026-12-22 numbers were produced by ad-hoc harnesses outside this repo
(`bench_live.py`/`bench_sqm.py`, incl. the SQM toggle); the equivalent in-repo
form is `scripts/bench-paired.sh` + `scripts/sampler-v2.sh` +
`scripts/parse-core-s.py`, with the SQM A/B done by manually toggling SQM —
see *Reproducing* below.

### Historical note: the old 5.57 observation vs today's paired figures

A later re-examination of the raw samples (same sampler/parser/threshold:
`eth1` RX, HZ=100, >500 Mbps windows) shows the old 5.57 core-s/GB wire value is
arithmetically real but **weak evidence**: a single burst of 9 one-second windows
(~1.1 GB) immediately after a reboot, against paired runs the same afternoon
reading 6.46-6.91 and today's 12 s x n=8-14 pairs. SQM timing is ambiguous for
that burst: the SQM config was already `enabled=1` from 2026-12-12 22:55
(snapshot), so the 5.57 may already include cake (SQM explaining ~0 of that gap),
whereas the 2026-12-12 18:45 2x2 table (5.63-5.89) was taken with SQM still OFF.
Today the previous build with SQM ON (~6.97) is close to the r9 build
(~6.82), so the module is not the cause. Indicative decomposition of the gap
to 5.57: SQM 0-0.30, short-burst/session variance 0.4-0.9, endpoint/rate/GRO
0.1-0.2, background at most +/-0.15 (idle 0.024 vs 0.04 core), two `tcpdump`
processes on `br-lan` active during the 2026-12-22 benches (0-0.4, unverified),
residue 0-0.4. At parity SQM OFF today (6.29) vs the 2x2 SQM-OFF values
(5.63-5.89) the remaining gap is 0.40-0.66. Treat 5.57 as an optimistic lower
bound from one session, not a baseline: the robust baselines are today's paired
6.29 (SQM OFF) / 6.82 (SQM ON), fastpath ON.

## 2026-12-22: r10 on OpenWrt 25.12.7 / kernel 6.12.122 (absolute, SQM ON)

Hardware validation of the **current** build `kmod-nat46-6.12.122.2026.12.22~9cf26317-r10`
(`/lib/modules/6.12.122/nat46.ko`, 65736 B, sha256
`95da4fc324e33e8507d90b4f97ab6df8b9df5b405a2166532679de8bc3a096b3`), measured
2026-12-22 14:40–14:48 CET on the GL-MT6000 running OpenWrt `25.12.7 r33553-be3d18fc70` /
kernel `6.12.122`. Router state was identical before and after: `# fastpath wan map-wan6_4
eth1.101`, SQM **ON** (cake `285Mbit` on `eth1`) for all three series,
`flow_offloading=1`/`flow_offloading_hw=1` with the patched fw4 ruleset excluding
`map-wan6_4`, flowtables `ft {eth1, lan1..5, phy0-ap0, phy1-ap0} flags offload` and
`ft46 {br-lan, map-wan6_4}`, `rps_cpus=e`, `rx-gro-list off`, `packet_steering=2`,
`nf_flowtable_tcp_timeout=30`. Network idle before/during the test (2 s `eth1` check:
RX 0.057 Mbps, TX 0.049 Mbps).

**Method (external harness, outside this repo):** `benchmarks/2026-12-22-25.12.7-r10/bench.py`
+ `analyze.py` in the operator's workspace (`NOTES.md` and `summary.json` there). Test host:
Fedora, `enp4s0` `192.168.1.5`, `disable_ipv6=1` — all traffic is IPv4 MAP-T (`curl -4`).
* Download: 8 parallel streams (n=10) or 1 stream (n=5) to Ookla Sky 50955
  `https://server-50955.prod.hosts.ooklaserver.net:8080/download?size=2000000000`,
  `curl -4 -s -o /dev/null --connect-timeout 5 --max-time 12`, 12 s/run.
* Upload: 4 parallel streams (n=6) `curl -4 -T <256 MB payload>` to
  `https://speed.cloudflare.com/__up`, 12 s/run, with cake 285M ON.
* 1 warmup run (6 s) discarded per series; 1 Hz SSH sampler on the router recording
  `date +%s`, `cpu0..3` from `/proc/stat` and `eth1` `rx_bytes`/`tx_bytes`, started 2 s
  before the traffic and stopped at the end of the curls. `HZ=100`;
  `busy_jiffies = sum(first 9 /proc/stat fields) - idle - iowait` over the four cores.
* Steady-state windows: `eth1` RX > 500 Mbps for download, `eth1` TX > 100 Mbps for
  upload (fallback at 300 Mbps defined but **not used**); typically 11/13 intervals per
  12 s run (10/13 in two download8 runs). First 1–2 intervals (slow-start/setup) and
  the last (curl teardown) are excluded; metrics describe steady state, not the whole run.
* Metrics: `wire_mbps` = mean of selected `Δbytes*8/dt/1e6` on `eth1`; `payload_mbps` =
  `sum(curl size_download|size_upload)*8/12/1e6`; `cores_avg` = `cpu_s/selected_duration`;
  `peak_1s_core` = `max(cpu_s_i/dt_i)`; `core_s_per_gb_wire` = `cpu_s/(GB wire eth1)`;
  `core/Gbps` = `cores_avg*1000/wire_mbps` = `core_s_per_gb_wire*0.125` (both formulas
  agreed on every run); `core_s_per_gb_payload` = `cpu_s/(GB payload*selected_duration/12)`
  (payload allocated proportionally to the selected intervals). All rows are
  **wire-based** unless labelled payload.

| Test (SQM cake ON) | wire Mbps (eth1) | payload Mbps | core mean | peak 1 s (core) | **core-s/GB wire** | core/Gbps | core-s/GB payload | n |
|---|---|---|---|---|---|---|---|---:|
| **Download 8 stream** | **965.41 ± 4.07** [958.37..971.62] | 886.64 ± 3.47 [881.40..891.79] | **0.84 ± 0.02** [0.80..0.88] | **1.00 ± 0.06** [0.89..1.06] | **6.94 ± 0.17** [6.60..7.26] | **0.87 ± 0.02** [0.82..0.91] | 7.55 ± 0.19 [7.18..7.92] | 10 |
| **Download 1 stream** | **739.46 ± 131.39** [547.01..843.81] | 676.16 ± 120.39 [497.91..777.49] | **0.97 ± 0.14** [0.78..1.12] | **1.16 ± 0.24** [0.88..1.54] | **10.56 ± 0.50** [9.98..11.35] | **1.32 ± 0.06** [1.25..1.42] | 11.55 ± 0.57 [10.89..12.47] | 5 |
| **Upload 4 stream (cake ON)** | **264.72 ± 11.47** [245.38..276.38] | 245.93 ± 6.52 [238.42..254.28] | **0.60 ± 0.05** [0.54..0.66] | **0.80 ± 0.11** [0.64..0.97] | **18.26 ± 0.89** [16.79..19.20] | **2.27 ± 0.12** [2.10..2.40] | 19.53 ± 1.27 [18.01..20.89] | 6 |

**Idle** (29 intervals / 30 s, no test traffic): **0.041 core** mean, **0.13 core** peak
(per-core: cpu0 0.48 %, cpu1 1.26 %, cpu2 1.69 %, cpu3 0.65 %).

Per-core busy % (mean ± sd over the runs):

| Test | cpu0 | cpu1 | cpu2 | cpu3 |
|---|---|---|---|---|
| Download 8 | 38.6 ± 0.9 % | 19.2 ± 3.3 % | 12.0 ± 4.1 % | 13.5 ± 3.1 % |
| Download 1 | 37.7 ± 4.2 % | 33.3 ± 21.1 % | 9.0 ± 8.4 % | 16.2 ± 13.5 % |
| Upload 4 | 15.4 ± 1.5 % | 18.8 ± 9.7 % | 13.3 ± 7.5 % | 13.0 ± 4.9 % |

**Comparison with previous figures** (all core-s/GB wire):

| Reference | Previous | r10 (25.12.7 / 6.12.122) | Delta / reading |
|---|---|---|---|
| r9 on 6.12.112, binding ON + SQM ON, 8 stream, 12 s, 8 A/B pairs | 6.82 @ ~964.7 wire / ~885.7 payload | **6.94 ± 0.17 @ 965.4 / 886.6** (n=10) | +0.12 (+1.8 %, within ~1 sd: **parity** in the noise) |
| r9 SQM ON vs OFF, 8 stream | 6.85 ON / 6.56 OFF (Δ +0.30 ± 0.22) | 6.94 with cake ON | consistent with the SQM-ON branch |
| r8 on 6.12.112, upload 4 stream (cake ON) | 278 Mbps / 0.74 core / 21.4 | **264.7 Mbps / 0.60 core / 18.26** | −4.8 % rate, −19 % core, −14.7 % core-s/GB; **indicative only**, different offload configuration (`flow_offloading=1/1` + patched fw4 today), not a controlled A/B |
| 2026-12-12, IPv6 8 stream + HW offload | 0.18–0.29 | 6.94 (MAP-T software) | MAP-T remains on CPU, expected |

**Limits:** no IPv6 test from the PC (`net.ipv6.conf.enp4s0.disable_ipv6=1`); all runs are
IPv4 MAP-T via `curl -4`. Upload includes cake 285 Mbit (production config), so 18.26
core-s/GB is the cost of SQM + MAP-T upload, not MAP-T alone; wire/payload ratio ~1.077
(265/246 Mbps) is encapsulation overhead (IPv6/UDP MAP-T + VLAN + L2). Shared real line:
the 1-stream rate declined across the 5 runs (`837.7, 810.0, 843.8, 658.8, 547.0 Mbps`
wire) while core-s/GB rose from 9.98 to 11.35 (fixed per-packet cost at lower rate), so
the 131 Mbps sd reflects line/endpoint variability, not a configuration change (state
verified identical before/after). `HZ=100` gives 0.01 core-s granularity per 1 s interval;
steady-state window selection excludes setup/teardown; `curl --max-time 12` may end
fractions of a second from the sampler, so `payload_mbps` uses the nominal 12 s;
Cloudflare `__up` with `-T` reports nonzero `size_upload` even on curl rc 28 (time limit),
verified on all six upload runs.

## Reproducing the measurement

`scripts/bench.sh` (now using `scripts/sampler-v2.sh` + `scripts/parse-core-s.py`, bytes
measured from curl's own counters) and `scripts/bench-paired.sh` are the in-repo rigs; point
them at your own router and endpoints, use the same window length for both variants, and
compute core-s/GB from `/proc/stat` deltas with the kernel's actual `CONFIG_HZ`. State the
byte basis (wire vs payload) with every number. Do not compare numbers from different
endpoints or different window lengths. The 2026-12-22 r10 absolute benchmark used a separate
external harness (`benchmarks/2026-12-22-25.12.7-r10/bench.py` + `analyze.py`, with
`NOTES.md`, `summary.json` and raw `.sam` samples); the historical single-flow rigs behind
the older rows (`singleflow-v4.sh` shape) are **not** in this repo. None of these external
raw outputs is regenerated by CI.

For the GSO single-flow rows, reproduce the same shape: start the `/proc/stat` sampler on the
router, wait ~2 s of pre-roll, run one `curl -4` TCP download for ~12 s from an unthrottled
source, stop the sampler ~2 s later, and repeat 5 times per variant (only the loaded `nat46.ko`
and the `rx-gro-list` setting change). Report core-s/GB as the headline, with Mbps and mean CPU
as context only.
