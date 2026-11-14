"""Development-only in-memory benchmark; not comparable to live VM E4 results."""
"""(Mostafa fatayri) AI[Chatgpt] helped me the develpment of this code ,
 this files was responisble to measure offline performance of the algorithm """

import argparse
import io
import json
from pathlib import Path
import resource
import sys
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scapy.all import rdpcap
from detector.detector import Detector


class NullOutput(io.TextIOBase):
    def write(self, text):
        return len(text)


def benchmark(pcap, repeats=200, baseline=None):
    if repeats < 1:
        raise ValueError("Repeats must be positive")
    packets = rdpcap(str(pcap))
    if not packets:
        raise ValueError("Cannot benchmark an empty capture")
    wall0, cpu0 = time.perf_counter(), time.process_time()
    processed = alerts = 0
    # Fresh state per pass avoids backwards pcap time and learning-window contamination.
    for _ in range(repeats):
        d = Detector(NullOutput())
        if baseline:
            d.load_baseline(baseline)
        for packet in packets:
            d.handle(packet)
        d.close()
        processed += d.n_pkts
        alerts += d.alert_count
    wall, cpu = time.perf_counter() - wall0, time.process_time() - cpu0
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_bytes = rss if sys.platform == "darwin" else rss * 1024
    return dict(
        label="development benchmark; includes resets, excludes disk decode",
        packets=len(packets) * repeats,
        arp_packets_processed=processed,
        wall_s=wall,
        cpu_s=cpu,
        packets_per_second=len(packets) * repeats / wall,
        peak_rss_mb=rss_bytes / 1e6,
        repeats=repeats,
        alerts=alerts,
        baseline_loaded=bool(baseline),
    )


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pcap")
    ap.add_argument("repeats", type=int, nargs="?", default=200)
    ap.add_argument("--baseline")
    ap.add_argument("--out")
    a = ap.parse_args()
    result = benchmark(a.pcap, a.repeats, a.baseline)
    text = json.dumps(result, indent=2) + "\n"
    print(text, end="")
    if a.out:
        Path(a.out).write_text(text)
