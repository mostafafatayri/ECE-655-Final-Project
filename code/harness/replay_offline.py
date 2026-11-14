"""Run the detector over received E1/E2 recordings into a separate derived folder."""

import argparse
import csv
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scapy.all import PcapReader
from detector.detector import Detector
 
## (Mostafa fatayri) on Ai assistance : chatgpt helped in the impleentation of this function 
def replay(raw, out, baseline, gateway_ip="10.10.10.1"):
    root, out = Path(raw).resolve(), Path(out).resolve()
    if root == out or root in out.parents:
        raise ValueError("Offline replay output must be outside data/raw")
    results = []
    with open(root / "index.csv", newline="") as stream:
        for item in csv.DictReader(stream):
            tid = item["trial_id"]
            path = (root / tid).resolve()
            if path.parent != root:
                raise ValueError("Unsafe trial path")
            if (item.get("experiment") or tid.split("-")[0]) not in ("E1", "E2"):
                continue
            target = out / tid
            target.mkdir(parents=True, exist_ok=True)
            with open(target / "scapy_offline.jsonl", "w") as alerts:
                d = Detector(alerts, gateway_ip=gateway_ip)
                d.load_baseline(baseline)
                with PcapReader(str(path / "monitor.pcap")) as packets:
                    for packet in packets:
                        d.handle(packet)
                d.close()
                stats = dict(trial_id=tid, mode="offline", **d.stats())
                results.append(stats)
                (target / "stats.json").write_text(json.dumps(stats, indent=2) + "\n")
    return results


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("raw")
    ap.add_argument("--out", default="analysis/offline")
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--gateway-ip", default="10.10.10.1")
    a = ap.parse_args()
    print("replayed", len(replay(a.raw, a.out, a.baseline, a.gateway_ip)), "trials; raw files untouched")
