"""Write six deterministic, synthetic, offline-only scenarios from guide Appendix B."""
"""(Mostafa fatayri) this is not a file that is used in the reall wrod scenarios it was here just to test how the algoriuthm works
AI[Chatgpt] helped me in this code """
import argparse
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scapy.all import ARP, Ether, wrpcap
from arp_config import load_config

GW_IP, GW_MAC = "10.10.10.1", "02:00:00:00:00:01"
VIC_IP, VIC_MAC = "10.10.10.10", "02:00:00:00:00:10"
ATT_IP, ATT_MAC = "10.10.10.66", "02:00:00:00:00:66"
BCAST = "ff:ff:ff:ff:ff:ff"


def pkt(t, packet):
    packet.time = t
    return packet


def who_has(t, src_mac, src_ip, dst_ip):
    return pkt(
        t,
        Ether(src=src_mac, dst=BCAST)
        / ARP(op=1, hwsrc=src_mac, psrc=src_ip, pdst=dst_ip, hwdst="00:00:00:00:00:00"),
    )


def is_at(t, src_mac, src_ip, dst_mac, dst_ip):
    return pkt(
        t, Ether(src=src_mac, dst=dst_mac) / ARP(op=2, hwsrc=src_mac, psrc=src_ip, hwdst=dst_mac, pdst=dst_ip)
    )


def clean(t0=0.0, secs=60, step=3.0, config=None):
    c = config or load_config()
    out, t = [], t0
    while t < t0 + secs:
        out.extend(
            [
                who_has(t, c["victim_mac"], c["victim_ip"], c["gateway_ip"]),
                is_at(t + 0.001, c["gateway_mac"], c["gateway_ip"], c["victim_mac"], c["victim_ip"]),
                who_has(t + 0.5, c["gateway_mac"], c["gateway_ip"], c["victim_ip"]),
                is_at(t + 0.501, c["victim_mac"], c["victim_ip"], c["gateway_mac"], c["gateway_ip"]),
            ]
        )
        t += step
    return out


def attack_two_way(t0, secs=20, step=1.0, config=None):
    c, out, t = config or load_config(), [], t0
    while t < t0 + secs:
        out.extend(
            [
                is_at(t, c["attacker_mac"], c["gateway_ip"], c["victim_mac"], c["victim_ip"]),
                is_at(t + 0.01, c["attacker_mac"], c["victim_ip"], c["gateway_mac"], c["gateway_ip"]),
            ]
        )
        t += step
    return out


def scenarios(config=None, epoch=0.0):
    c = config or load_config()
    base = clean(epoch, config=c)
    start = epoch + 60
    gratuitous = [
        is_at(start + i, c["attacker_mac"], c["gateway_ip"], BCAST, c["gateway_ip"]) for i in range(20)
    ]
    new_mac = "02:00:00:00:00:77"
    # An explicit gateway request makes the changed victim's reply solicited (R1 only).
    changed = [
        who_has(start, new_mac, c["victim_ip"], c["gateway_ip"]),
        is_at(start + 0.001, c["gateway_mac"], c["gateway_ip"], new_mac, c["victim_ip"]),
        who_has(start + 1.999, c["gateway_mac"], c["gateway_ip"], c["victim_ip"]),
        is_at(start + 2, new_mac, c["victim_ip"], c["gateway_mac"], c["gateway_ip"]),
    ]
    burst = [
        is_at(start + i * 0.005, c["attacker_mac"], c["gateway_ip"], c["victim_mac"], c["victim_ip"])
        for i in range(200)
    ]
    return {
        "clean": base,
        "attack_two_way": base + attack_two_way(start, config=c),
        "attack_gratuitous": base + gratuitous,
        "attack_low_rate": base + attack_two_way(start, secs=90, step=30, config=c),
        "benign_mac_change": base + changed,
        "burst": base + burst,
    }


def write_scenarios(out_dir, config=None, epoch=0.0):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    result = {}
    for name, packets in scenarios(config, epoch).items():
        packets = sorted(packets, key=lambda p: float(p.time))
        path = out / f"{name}.pcap"
        wrpcap(str(path), packets)
        result[name] = {"path": str(path), "packets": len(packets)}
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", default="detector/pcaps")
    ap.add_argument("--config")
    ap.add_argument("--epoch", type=float, default=0.0)
    args = ap.parse_args()
    for name, value in write_scenarios(args.out_dir, load_config(args.config), args.epoch).items():
        print(name, value["packets"], "packets ->", value["path"])


if __name__ == "__main__":
    main()
