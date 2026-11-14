"""(Mostafa fatayri)
It contains helper functions for reading:
- E2: how many false alarms each tool produced.
- E3: captured-password counts and gateway neighbour-entry observations.
- E4: CPU, memory, packet counters and detection under load.
- E5: throughput from iperf3 and round-trip time from ping.
It extracts measurements from saved files. The statistical summaries and plots are produced later by the analysis code.
"""

import json
from pathlib import Path
import re

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from harness.parse import scapy_times, text_times

# (Mostafa fatayri) on AI assistance: ChatGPT generated per-tool alert counting, including separate confirmed 
# Scapy counts and missing-log handling.
def count_alerts(trial_dir, *, snort_pattern=None, include_confirmed=False):
    directory = Path(trial_dir)
    counts = {}
    for tool in ("arpwatch", "snort"):
        path = directory / f"{tool}.log"
        counts[tool] = len(text_times(path, tool, snort_pattern)) if path.is_file() else None
    path = directory / "scapy.jsonl"
    counts["scapy"] = len(scapy_times(path)) if path.is_file() else None
    if include_confirmed:
        counts["scapy_confirmed"] = len(scapy_times(path, True)) if path.is_file() else None
    return counts

##(Mostafa fatayri) on AI assistance: helped in correcting this funtion 
def iperf_mbps(path):
    with open(path) as stream:
        data = json.load(stream)
    if data.get("error"):
        raise ValueError(f"{path}: iperf3 error: {data['error']}")
    try:
        bps = float(data["end"]["sum_received"]["bits_per_second"])
    except (KeyError, TypeError) as error:
        raise ValueError(f"{path}: need iperf3 TCP end.sum_received.bits_per_second") from error
    if bps < 0 or not __import__("math").isfinite(bps):
        raise ValueError(f"{path}: invalid throughput")
    return bps / 1e6

##(Mostafa fatayri) on AI assistance: formated this function
def ping_stats(path):
    match = re.search(
        r"(?:rtt|round-trip).*?=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s*ms", Path(path).read_text()
    )
    if not match:
        raise ValueError(f"{path}: no RTT summary (all packets lost or malformed ping output)")
    return tuple(map(float, match.groups()))


def ping_loss(path):
    match = re.search(r"([\d.]+)%\s+packet loss", Path(path).read_text())
    return float(match.group(1)) if match else None


def e3_attack_success(trial_dir):
    text = (Path(trial_dir) / "creds.txt").read_text().strip()
    # This file is a count, never plaintext credentials.
    if not re.fullmatch(r"\d+", text):
        raise ValueError("creds.txt must contain a nonnegative integer capture count (0 for failure)")
    return int(text) > 0


def neighbour_changed(path, gateway_ip, gateway_mac):
    lines = [
        line
        for line in Path(path).read_text().splitlines()
        if re.search(rf"(?<![\d.]){re.escape(gateway_ip)}(?![\d.])", line)
    ]
    macs = [
        match.group(1).lower()
        for line in lines
        if (match := re.search(r"lladdr\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2})", line, re.I))
    ]
    return any(mac != gateway_mac.lower() for mac in macs) if macs else None


def tcpdump_drops(path):
    matches = re.findall(r"(\d+) packets? dropped by kernel", Path(path).read_text())
    return int(matches[-1]) if matches else None


# (Mostafa fatayri) on AI assistance: ChatGPT/Codex generated E4 sample validation, repetition-level CPU/memory averages,
# packet-count checks and mapping-alert detection under load.
def read_e4(directory, meta, include_confirmed=False):
    """One row per independent repetition; per-second samples are averaged first."""
    import pandas as pd

    directory = Path(directory)
    csv_path = directory / meta.get("cpu_file", "cpu.csv")
    samples = pd.read_csv(csv_path)
    if not {"cpu_percent", "rss_mb"} <= set(samples.columns) or samples.empty:
        raise ValueError(f"{csv_path}: empty or invalid sampler CSV")
    for column in ("cpu_percent", "rss_mb"):
        samples[column] = pd.to_numeric(samples[column], errors="raise")
        if samples[column].isna().any() or (samples[column] < 0).any():
            raise ValueError(f"{csv_path}: invalid {column}")
    sent = int(meta["sent_packets"])
    if sent <= 0:
        raise ValueError("sent_packets must be positive")
    processed = None
    stats_path = directory / "scapy_stats.json"
    if stats_path.is_file():
        processed = json.loads(stats_path.read_text())["arp_packets_processed"]
    else:
        stats_path = directory / "scapy_stats.txt"
        if stats_path.is_file():
            match = re.search(r"arp_packets_processed\s+(\d+)", stats_path.read_text())
            processed = int(match.group(1)) if match else None
    if processed is not None and not 0 <= processed <= sent:
        raise ValueError("Scapy processed count exceeds sent count; isolate replay traffic/window")
    log_path = directory / "tcpdump.log"
    drop = tcpdump_drops(log_path) if log_path.is_file() else None
    detected = None
    if meta.get("traffic") == "attack_mix":
        tool = meta["tool"]
        counts = count_alerts(directory, include_confirmed=include_confirmed)
        # R5 fires on benign high load too; only mapping-conflict rules establish Scapy attack detection.
        if tool == "scapy" and (directory / "scapy.jsonl").is_file():
            from harness.parse import scapy_events

            detected = int(
                any(
                    e["rule"] in {"R1_mac_changed", "R2_gateway_second_mac", "R3_mac_multi_ip"}
                    for e in scapy_events(directory / "scapy.jsonl")
                )
            )
        elif counts.get(tool) is not None:
            detected = int(counts[tool] > 0)
    return dict(
        trial_id=directory.name,
        tool=meta["tool"],
        rate=int(meta["rate"]),
        traffic=meta["traffic"],
        cpu_percent=samples.cpu_percent.mean(),
        rss_mb=samples.rss_mb.mean(),
        samples=len(samples),
        sent_packets=sent,
        processed_packets=processed,
        processed_loss=(sent - processed) / sent if processed is not None else None,
        kernel_dropped=drop,
        detected=detected,
    )
