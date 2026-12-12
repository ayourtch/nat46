#!/usr/bin/env python3
"""core-s/GB from sampler-v2.sh output, over intervals with RX > threshold.

Assumes CONFIG_HZ=100 (the OpenWrt default). The byte count is wire bytes
on the sampled interface; see docs/BENCHMARKS.md for the payload note.
"""
import sys, statistics

def parse(path):
    blocks, cur = [], None
    for line in open(path):
        line = line.strip()
        if line.startswith("TS "):
            if cur: blocks.append(cur)
            cur = {"ts": int(line.split()[1]), "cpu": {}, "rx": None}
        elif line.startswith("cpu") and cur is not None:
            p = line.split(); cur["cpu"][p[0]] = [int(x) for x in p[1:11]]
        elif line.startswith("RX ") and cur is not None:
            cur["rx"] = int(line.split()[1])
    if cur: blocks.append(cur)
    return blocks

def main(path, threshold=500):
    rows = []
    for a, c in zip(parse(path), parse(path)[1:]):
        dt = c["ts"] - a["ts"]
        if dt <= 0 or dt > 2.5 or a["rx"] is None or c["rx"] is None:
            continue
        busy = 0.0
        for cpu in a["cpu"]:
            if cpu == "cpu" or cpu not in c["cpu"]: continue
            da, dc = a["cpu"][cpu], c["cpu"][cpu]
            busy += (sum(dc) - sum(da)) - ((dc[3]-da[3]) + (dc[4]-da[4]))
        cores = busy / (dt * 100.0)
        rxb = c["rx"] - a["rx"]
        rows.append((c["ts"], cores, rxb * 8 / dt / 1e6, rxb, dt))
    sel = [r for r in rows if r[2] > threshold]
    if not sel:
        print("no interval above threshold"); return 1
    cpu_s = sum(r[1] * r[4] for r in sel)
    gb = sum(r[3] for r in sel) / 1e9
    print(f"windows: {len(sel)}/{len(rows)}  mean {sum(r[2] for r in sel)/len(sel):.0f} Mbps")
    print(f"core-s/GB (wire): {cpu_s/gb:.2f}")
    print(f"core-s/GB (payload x1.046): {cpu_s/gb*1.046:.2f}")

if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
