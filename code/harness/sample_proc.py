"""Sample a process once per second: PID seconds output.csv [--interval 1]."""

import argparse
import csv
from pathlib import Path
import time
import psutil


def sample(pid, seconds, out_path, interval=1.0):
    if seconds <= 0 or interval <= 0:
        raise ValueError("Duration and interval must be positive")
    process = psutil.Process(pid)
    process.cpu_percent(None)  # prime, discard the first meaningless reading
    start, count = time.monotonic(), 0
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["t_s", "cpu_percent", "rss_mb"])
        while (count + 1) * interval <= seconds + 1e-9:
            target = start + (count + 1) * interval
            time.sleep(max(0, target - time.monotonic()))
            try:
                cpu, memory = process.cpu_percent(None), process.memory_info().rss / 1e6
            except psutil.NoSuchProcess:
                break
            writer.writerow([round(time.monotonic() - start, 6), cpu, round(memory, 6)])
            stream.flush()
            count += 1
    return count


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pid", type=int)
    ap.add_argument("seconds", type=float)
    ap.add_argument("out")
    ap.add_argument("--interval", type=float, default=1.0)
    a = ap.parse_args()
    print("samples", sample(a.pid, a.seconds, a.out, a.interval))
