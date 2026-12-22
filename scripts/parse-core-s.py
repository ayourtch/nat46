#!/usr/bin/env python3
"""core-s/GB from sampler-v2.sh output, over intervals with RX > threshold.

Assumes CONFIG_HZ=100 (the OpenWrt default). The byte count is *wire* bytes
on the sampled interface (RX direction): Ethernet/IP headers included, so
wire GB >= payload GB. The "payload" line applies the factor used in
docs/BENCHMARKS.md: payload ~= wire / 1.046, hence
core-s/GB(payload) = core-s/GB(wire) x 1.046. Treat it as an estimate tied
to that factor, not a measurement.

Threshold: intervals are selected by wire RX rate. Default 500 Mbps;
override with --threshold-mbps N or CORE_S_THRESHOLD_MBPS=N. Selection is
reported explicitly (selected/total) so a heavily filtered run is visible.

Output (first three lines are the historical format, kept for consumers
such as bench-paired.sh that read line 2):
  windows: <sel>/<total>  mean <Mbps> Mbps (wire RX, intervals > <thr> Mbps)
  core-s/GB (wire): <x>
  core-s/GB (payload x1.046): <y>
  wire GB: <gb>  cpu-s: <cpu_s>  (selected intervals only)
"""
import argparse
import os
import sys


def parse(path):
    blocks, cur = [], None
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("TS "):
                if cur:
                    blocks.append(cur)
                cur = {"ts": int(line.split()[1]), "cpu": {}, "rx": None}
            elif line.startswith("cpu") and cur is not None:
                p = line.split()
                if len(p) >= 11:  # truncated cpu lines are skipped, not fatal
                    cur["cpu"][p[0]] = [int(x) for x in p[1:11]]
            elif line.startswith("RX ") and cur is not None:
                cur["rx"] = int(line.split()[1])
    if cur:
        blocks.append(cur)
    return blocks


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("path", help="sampler-v2.sh output file")
    env_thr = os.environ.get("CORE_S_THRESHOLD_MBPS", "500")
    try:
        env_thr_val = float(env_thr)
    except ValueError:
        print(f"error: CORE_S_THRESHOLD_MBPS={env_thr!r} is not a number", file=sys.stderr)
        return 2
    ap.add_argument("--threshold-mbps", type=float, default=env_thr_val,
                    help="wire RX rate threshold in Mbps (default 500, env CORE_S_THRESHOLD_MBPS)")
    args = ap.parse_args(argv)
    threshold = args.threshold_mbps

    try:
        blocks = parse(args.path)
    except (OSError, ValueError, IndexError) as e:
        print(f"error: cannot parse {args.path}: {e}", file=sys.stderr)
        return 2

    rows = []
    for a, c in zip(blocks, blocks[1:]):
        dt = c["ts"] - a["ts"]
        if dt <= 0 or dt > 2.5 or a["rx"] is None or c["rx"] is None:
            continue
        rxb = c["rx"] - a["rx"]
        if rxb < 0:  # counter reset/wrap: not a usable interval
            continue
        busy = 0.0
        for cpu in a["cpu"]:
            if cpu == "cpu" or cpu not in c["cpu"]:
                continue
            da, dc = a["cpu"][cpu], c["cpu"][cpu]
            busy += (sum(dc) - sum(da)) - ((dc[3] - da[3]) + (dc[4] - da[4]))
        cores = busy / (dt * 100.0)
        rows.append((c["ts"], cores, rxb * 8 / dt / 1e6, rxb, dt))

    sel = [r for r in rows if r[2] > threshold]
    if not sel:
        print(f"no interval above threshold {threshold:g} Mbps (wire RX)")
        return 1
    if len(sel) < len(rows):
        print(f"note: only {len(sel)}/{len(rows)} intervals above {threshold:g} Mbps "
              f"were selected; low-rate intervals are excluded", file=sys.stderr)
    cpu_s = sum(r[1] * r[4] for r in sel)
    gb = sum(r[3] for r in sel) / 1e9
    if gb <= 0:
        print("error: selected intervals carry zero wire bytes", file=sys.stderr)
        return 1
    mean_mbps = sum(r[2] for r in sel) / len(sel)
    print(f"windows: {len(sel)}/{len(rows)}  mean {mean_mbps:.0f} Mbps "
          f"(wire RX, intervals > {threshold:g} Mbps)")
    print(f"core-s/GB (wire): {cpu_s / gb:.2f}")
    print(f"core-s/GB (payload x1.046): {cpu_s / gb * 1.046:.2f}")
    print(f"wire GB: {gb:.3f}  cpu-s: {cpu_s:.2f}  (selected intervals only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
