"""Change only R4 request TTL on a fixed capture; outputs counts, not detection accuracy."""

import argparse
import io
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pandas as pd
from scapy.all import PcapReader
from detector.detector import Detector


def sensitivity(pcap, baseline=None, ttls=(1.0, 5.0, 10.0)):
    rows = []
    for ttl in ttls:
        out = io.StringIO()
        d = Detector(out, req_ttl=ttl)
        if baseline:
            d.load_baseline(baseline)
        with PcapReader(str(pcap)) as packets:
            for packet in packets:
                d.handle(packet)
        d.close()
        events = [json.loads(line) for line in out.getvalue().splitlines()]
        for rule in sorted({e["rule"] for e in events}):
            selected = [e for e in events if e["rule"] == rule]
            rows.append(
                dict(req_ttl_s=ttl, rule=rule, alerts=len(selected), first_ts=min(e["ts"] for e in selected))
            )
    return pd.DataFrame(rows, columns=["req_ttl_s", "rule", "alerts", "first_ts"])


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pcap")
    ap.add_argument("--baseline")
    ap.add_argument("--out", default="analysis/sensitivity.csv")
    a = ap.parse_args()
    sensitivity(a.pcap, a.baseline).to_csv(a.out, index=False)
    print(a.out)
