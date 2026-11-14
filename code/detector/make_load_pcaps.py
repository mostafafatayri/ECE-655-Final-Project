"""Write E4 pcaps, exactly 1000 packets each by default. Never sends traffic."""
"""(Mostafa fatayri) this file is usefull for both the sythatic devellopment and real lab test scarios"""

import argparse
import json
from pathlib import Path
import random
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scapy.all import wrpcap
from arp_config import load_config
from detector.make_test_pcaps import who_has, is_at


def make(n=1000, attack_fraction=0.04, config=None, seed=42, rate=100):
    if n < 1 or rate <= 0 or not 0 <= attack_fraction < 1:
        raise ValueError("Need n > 0, rate > 0 and 0 <= attack_fraction < 1")
    c, rng = config or load_config(), random.Random(seed)
    hosts = [(f"10.10.10.{i}", f"02:00:00:00:01:{i:02x}") for i in range(100, 150)]
    hosts += [(c["gateway_ip"], c["gateway_mac"]), (c["victim_ip"], c["victim_mac"])]
    # The experiment fixes the lab subnet. Reject accidental collisions in custom configs.
    if len({ip for ip, _ in hosts}) != 52 or len({mac for _, mac in hosts}) != 52:
        raise ValueError("E4 synthetic host pool collides with the configured gateway/victim")
    n_attack = round(n * attack_fraction)
    n_benign, packets, forged = n - n_attack, [], 0
    while n_benign or forged < n_attack:
        # Spread 40 forged replies among 960 benign packets instead of a probability per pair.
        if forged < n_attack and len(packets) >= (forged + 1) * n / max(n_attack, 1) - 1:
            packets.append(is_at(0, c["attacker_mac"], c["gateway_ip"], c["victim_mac"], c["victim_ip"]))
            forged += 1
        elif n_benign:
            (ip1, m1), (ip2, m2) = rng.sample(hosts, 2)
            packets.append(who_has(0, m1, ip1, ip2))
            n_benign -= 1
            if n_benign:
                packets.append(is_at(0, m2, ip2, m1, ip1))
                n_benign -= 1
        else:
            packets.append(is_at(0, c["attacker_mac"], c["gateway_ip"], c["victim_mac"], c["victim_ip"]))
            forged += 1
    for i, packet in enumerate(packets):
        packet.time = i / rate
    return packets, hosts


def write_load(out_dir, config=None, n=1000):
    c, out = config or load_config(), Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, fraction in (("load_benign", 0), ("load_attack_mix", 0.04)):
        packets, hosts = make(n=n, attack_fraction=fraction, config=c)
        wrpcap(str(out / f"{name}.pcap"), packets)
    table = dict(hosts)
    inverse = {}
    for ip, mac in hosts:
        inverse.setdefault(mac, []).append(ip)
    (out / "load_baseline.json").write_text(
        json.dumps(dict(schema_version=1, gateway_ip=c["gateway_ip"], table=table, mac_ips=inverse), indent=2)
        + "\n"
    )
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", default="detector/pcaps")
    ap.add_argument("--config")
    ap.add_argument("--packets", type=int, default=1000)
    a = ap.parse_args()
    print("written", write_load(a.out_dir, load_config(a.config), a.packets))
