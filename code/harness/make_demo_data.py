# (Mostafa fatayri) AI DISCLOSURE 
# ChatGPT generated and revised this demo-data generator using the supplied
# instructions. Assistance covers all functions, nested helpers, fixture
# generation and command-line code. 

"""Synthetic integration fixtures. Mock arpwatch/Snort/resource/service values are NOT findings."""

import argparse
import csv
import io
import json
from pathlib import Path
import random
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scapy.all import ARP, Ether, wrpcap
from arp_config import load_config
from detector.detector import Detector
from detector.make_test_pcaps import scenarios, is_at, who_has

EPOCH = 1793000000.0

 
def detector_log(packets, path):
    out = io.StringIO()
    d = Detector(out)
    for packet in sorted(packets, key=lambda p: float(p.time)):
        rebuilt = Ether(bytes(packet))
        rebuilt.time = packet.time
        d.handle(rebuilt)
    d.close()
    Path(path).write_text(out.getvalue())
    return d.stats()


def make_demo(root, repetitions=3):
    root, c, rng = Path(root), load_config(), random.Random(655)
    root.mkdir(parents=True, exist_ok=True)
    if (root / "index.csv").exists():
        raise ValueError("Demo output already exists; choose a new directory")
    marker = dict(
        synthetic=True,
        purpose="Integration fixtures only; never use as experimental findings",
        scapy="actual offline rule execution; no live probes",
        other_tools="invented fixture log lines, not actual tool executions",
        E3_E4_E5="invented fixture measurements; not VM or network measurements",
    )
    (root / "SYNTHETIC_DATA.json").write_text(json.dumps(marker, indent=2) + "\n")
    index = []

    def folder(experiment, variant, config, rep, meta=None):
        tid = f"{experiment}-{variant}-{config}-{rep:03d}"
        path = root / tid
        path.mkdir()
        index.append(dict(trial_id=tid, variant=variant, config=config, epoch=EPOCH, experiment=experiment))
        (path / "meta.json").write_text(json.dumps(dict(synthetic=True, **(meta or {})), indent=2) + "\n")
        return path

    def mock_logs(path, attack=True):
        for tool, latency, probability in (("arpwatch", 0.3, 0.85), ("snort", 0.05, 0.65)):
            message = "changed ethernet address" if tool == "arpwatch" else "[**] [112:1:1] ARP event"
            present = rng.random() < probability if attack else False
            (path / f"{tool}.log").write_text(f"{EPOCH + 60 + latency:.6f} {message}\n" if present else "")

    for rep in range(1, repetitions + 1):
        for variant, name in (
            ("V1", "attack_two_way"),
            ("V2", "attack_two_way"),
            ("V3", "attack_gratuitous"),
            ("V4", "attack_low_rate"),
            ("V5", "attack_two_way"),
        ):
            settings = dict(c)
            if variant == "V5":
                settings["attacker_mac"] = f"02:aa:bb:cc:{rep // 256:02x}:{rep % 256:02x}"
            packets = scenarios(settings, EPOCH)[name]
            if variant == "V2":
                packets = [
                    p for p in packets if not (float(p.time) >= EPOCH + 60 and p[ARP].psrc == c["victim_ip"])
                ]
            path = folder("E1", variant, "none", rep)
            wrpcap(str(path / "monitor.pcap"), packets)
            detector_log(packets, path / "scapy.jsonl")
            mock_logs(path)
            (path / "attack.log").write_text(f"{EPOCH + 60} synthetic attack marker (T0 uses pcap)\n")
            if variant == "V1":
                # Explicitly mocked timing row to exercise the restoration parser/statistics.
                (path / "restore.json").write_text(
                    json.dumps(
                        dict(
                            restored=rep != 2,
                            restored_ms=300 + rep * 10 if rep != 2 else None,
                            timing_origin="first_alert",
                            synthetic=True,
                        )
                    )
                    + "\n"
                )
        for event in ("B1", "B2", "B3", "B4", "B5"):
            packets = scenarios(c, EPOCH)["clean"]
            if event == "B1":
                packets += [
                    is_at(EPOCH + 60, c["victim_mac"], c["victim_ip"], "ff:ff:ff:ff:ff:ff", c["victim_ip"])
                ]
            elif event == "B2":
                packets += [who_has(EPOCH + 60, c["victim_mac"], c["victim_ip"], c["gateway_ip"])]
            elif event == "B3":
                packets = scenarios(c, EPOCH)["benign_mac_change"]
            elif event == "B4":
                packets += [
                    is_at(EPOCH + 60, c["victim_mac"], "10.10.10.11", c["gateway_mac"], c["gateway_ip"])
                ]
            else:
                for i in range(30):
                    packets += [
                        who_has(EPOCH + 60 + i * 0.01, c["victim_mac"], c["victim_ip"], c["gateway_ip"]),
                        is_at(
                            EPOCH + 60 + i * 0.01 + 0.001,
                            c["gateway_mac"],
                            c["gateway_ip"],
                            c["victim_mac"],
                            c["victim_ip"],
                        ),
                    ]
            path = folder("E2", event, "none", rep, {"event": event})
            wrpcap(str(path / "monitor.pcap"), packets)
            detector_log(packets, path / "scapy.jsonl")
            mock_logs(path, attack=False)
            if event == "B3":
                (path / "arpwatch.log").write_text(f"{EPOCH + 62} changed ethernet address\n")
        for config in ("C1", "C2"):
            for variant in ("V1", "V3"):
                path = folder("E3", variant, config, rep)
                (path / "creds.txt").write_text("1\n" if config == "C1" and rep % 2 else "0\n")
                (path / "neigh.txt").write_text(
                    f"{c['gateway_ip']} dev enp0s3 lladdr {c['gateway_mac']} PERMANENT\n"
                )
        for traffic in ("benign", "attack_mix"):
            for tool, factor in (("arpwatch", 0.6), ("snort", 0.8), ("scapy", 1.0)):
                for rate in (100, 1000, 10000):
                    path = folder(
                        "E4",
                        f"{tool}-{rate}",
                        traffic,
                        rep,
                        dict(tool=tool, rate=rate, traffic=traffic, sent_packets=1000),
                    )
                    rows = [
                        dict(
                            t_s=i + 1,
                            cpu_percent=max(0.0, rate / 500 * factor + rng.uniform(0, 1)),
                            rss_mb=30 + 50 * factor + rng.random(),
                        )
                        for i in range(10)
                    ]
                    with open(path / "cpu.csv", "w", newline="") as stream:
                        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
                        writer.writeheader()
                        writer.writerows(rows)
                    if tool == "scapy":
                        (path / "scapy_stats.json").write_text('{"arp_packets_processed":1000}\n')
                    (path / "tcpdump.log").write_text("0 packets dropped by kernel\n")
                    for name in ("arpwatch.log", "snort.log", "scapy.jsonl"):
                        (path / name).write_text("")
                    if traffic == "attack_mix":
                        if tool == "scapy":
                            (path / "scapy.jsonl").write_text(
                                json.dumps(dict(ts=EPOCH + 1, rule="R2_gateway_second_mac", verified=None))
                                + "\n"
                            )
                        else:
                            message = (
                                "changed ethernet address" if tool == "arpwatch" else "[112:1:1] ARP event"
                            )
                            (path / f"{tool}.log").write_text(f"{EPOCH + 1} {message}\n")
        for condition, speed, rtt in (
            ("baseline", 100, 1),
            ("attack", 80, 2.5),
            ("forwarding_disabled", 0, None),
        ):
            path = folder("E5", "V1", condition, rep, dict(condition=condition))
            throughput = speed * (1 + rng.uniform(-0.03, 0.03))
            (path / "iperf.json").write_text(
                json.dumps({"end": {"sum_received": {"bits_per_second": throughput * 1e6}}})
            )
            if rtt is None:
                (path / "ping.txt").write_text("10 packets transmitted, 0 received, 100% packet loss\n")
            else:
                value = rtt + rng.uniform(-0.1, 0.1)
                (path / "ping.txt").write_text(
                    f"10 packets transmitted, 10 received, 0% packet loss\n"
                    f"rtt min/avg/max/mdev = {value - 0.1:.4f}/{value:.4f}/{value + 0.1:.4f}/0.1 ms\n"
                )
    with open(root / "index.csv", "w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["trial_id", "variant", "config", "epoch", "experiment"])
        writer.writeheader()
        writer.writerows(index)
    return len(index)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out")
    ap.add_argument("--repetitions", type=int, default=3)
    a = ap.parse_args()
    print("synthetic folders:", make_demo(a.out, a.repetitions))
