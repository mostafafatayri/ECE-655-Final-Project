"""(Mostafa fatayri)
It opens the trial monitor.pcap and finds T0: the first ARP packet claiming the gateways IP with a MAC different 
from the real gateways MAC. It then reads the arpwatch, Snort and Scapy logs to find the earliest qualifying alert 
at or after T0. Example: if the first forged packet is at 60.00 s and an alert is at 60.15 s, detection latency 
is 150 ms. Missing logs are marked unavailable; an existing empty log means no detection.
"""

import argparse
import csv
import json
from pathlib import Path
import re
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scapy.all import ARP, PcapReader
from arp_config import load_config
from detector.detector import RULES

GW_IP, GW_MAC = "10.10.10.1", "02:00:00:00:00:01"
EPOCH = r"^(\d+(?:\.\d+)?)\s+"
PATTERNS = {
    "arpwatch": re.compile(EPOCH + r".*(?:changed ethernet address|flip flop)", re.I),
    "snort": re.compile(EPOCH + r".*\[112:"),
}

# (Mostafa fatayri) on AI assistance : ChatGPT generated the capture scan that 
# finds the first foreign gateway claim, using the T0 definition from the project guide.
def attack_t0(pcap_path, gateway_ip=GW_IP, gateway_mac=GW_MAC):
    with PcapReader(str(pcap_path)) as packets:
        for packet in packets:
            if (
                ARP in packet
                and packet[ARP].op in (1, 2)
                and packet[ARP].psrc == gateway_ip
                and packet[ARP].hwsrc.lower() != gateway_mac.lower()
            ):
                return float(packet.time)
    return None


# (Mostafa fatayri) on AI assistance : ChatGPT generated JSONL parsing, 
# timestamp checks and exclusion of detector lifecycle messages.
def scapy_events(path):
    events = []
    with open(path) as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                # Lifecycle messages must never count as detections or false alarms.
                if event.get("rule") in RULES:
                    event["ts"] = float(event["ts"])
                    if not __import__("math").isfinite(event["ts"]):
                        raise ValueError("non-finite timestamp")
                    events.append(event)
            except (ValueError, TypeError, KeyError) as error:
                raise ValueError(f"{path}:{number}: malformed Scapy event: {error}") from error
    return events


def scapy_times(path, confirmed=False):
    return [
        e["ts"]
        for e in scapy_events(path)
        if not confirmed
        or (e["rule"] in {"R1_mac_changed", "R2_gateway_second_mac"} and e.get("verified") is True)
    ]


def text_times(path, tool, snort_pattern=None):
    pattern = PATTERNS[tool]
    if tool == "snort" and snort_pattern is not None:
        pattern = re.compile(EPOCH + r".*(?:" + snort_pattern + r")", re.I)
    times = []
    with open(path, errors="strict") as stream:
        for number, line in enumerate(stream, 1):
            match = pattern.match(line)
            if match:
                times.append(float(match.group(1)))
            # Matching alarm without the monitor epoch means the trial cannot be timed.
            elif (tool == "arpwatch" and re.search(r"changed ethernet address|flip flop", line, re.I)) or (
                tool == "snort" and re.search(snort_pattern or r"\[112:", line)
            ):
                raise ValueError(f"{path}:{number}: alert has no monitor epoch; use tsline.py")
    return times


def first_alert_scapy(path, t0, confirmed=False):
    if not Path(path).is_file():
        return None
    return min((t for t in scapy_times(path, confirmed) if t >= t0), default=None)


def first_alert_text(path, tool, t0):
    if not Path(path).is_file():
        return None
    return min((t for t in text_times(path, tool) if t >= t0), default=None)


def row(trial_id, variant, config, tool, t0, t_alert, status="ok", pre_t0_alerts=0):
    valid = status == "ok"
    return dict(
        trial_id=trial_id,
        variant=variant,
        config=config,
        tool=tool,
        t0=t0,
        t_alert=t_alert,
        detected=int(t_alert is not None) if valid else None,
        latency_ms=round((t_alert - t0) * 1000, 3) if valid and t_alert is not None else None,
        status=status,
        pre_t0_alerts=pre_t0_alerts,
    )


# (Mostafa fatayri) on AI assistance : ChatGPT/Codex generated the trial-folder
# processing and checks for missing captures, missing logs and absent attack evidence.
def parse_trial(d, variant, config="none", *, lab_config=None, include_confirmed=False):
    directory, settings = Path(d), lab_config or load_config()
    tid = directory.name
    tools = ["arpwatch", "snort", "scapy"] + (["scapy_confirmed"] if include_confirmed else [])
    pcap = directory / "monitor.pcap"
    if not pcap.is_file():
        return [row(tid, variant, config, tool, None, None, "missing_pcap") for tool in tools]
    t0 = attack_t0(pcap, settings["gateway_ip"], settings["gateway_mac"])
    rows = []
    for tool in tools:
        path = directory / ("scapy.jsonl" if tool.startswith("scapy") else tool + ".log")
        if not path.is_file():
            rows.append(row(tid, variant, config, tool, t0, None, "missing_log"))
            continue
        if t0 is None:
            rows.append(row(tid, variant, config, tool, None, None, "no_attack_in_pcap"))
            continue
        times = (
            scapy_times(path, tool == "scapy_confirmed")
            if tool.startswith("scapy")
            else text_times(path, tool, settings.get("snort_pattern"))
        )
        t_alert = min((t for t in times if t >= t0), default=None)
        rows.append(row(tid, variant, config, tool, t0, t_alert, pre_t0_alerts=sum(t < t0 for t in times)))
    return rows

# (Mostafa fatayri) on AI assistance: ChatGPT finilozed the code here 
if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("trial_dir")
    ap.add_argument("variant")
    ap.add_argument("config", nargs="?", default="none")
    ap.add_argument("--lab-config")
    ap.add_argument("--include-confirmed", action="store_true")
    a = ap.parse_args()
    result = parse_trial(
        a.trial_dir,
        a.variant,
        a.config,
        lab_config=load_config(a.lab_config),
        include_confirmed=a.include_confirmed,
    )
    writer = csv.DictWriter(sys.stdout, fieldnames=list(result[0]))
    writer.writeheader()
    writer.writerows(result)
