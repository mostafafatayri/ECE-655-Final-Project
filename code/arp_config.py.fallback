"""Lab configuration + validators (fallback reconstruction of the empty arp_config.py)."""
import ipaddress
import json
import re

DEFAULTS = {
    "gateway_ip": "10.10.10.1",
    "victim_ip": "10.10.10.10",
    "attacker_ip": "10.10.10.66",
    "monitor_ip": "10.10.10.99",
    "gateway_mac": "02:00:00:00:00:01",
    "victim_mac": "02:00:00:00:00:10",
    "attacker_mac": "02:00:00:00:00:66",
    "monitor_mac": "02:00:00:00:00:99",
    "synthetic": True,
    "snort_pattern": None,
}
_MAC = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def ipv4(v):
    return str(ipaddress.IPv4Address(str(v).strip()))


def mac_address(v):
    v = str(v).strip().lower().replace("-", ":")
    if not _MAC.match(v):
        raise ValueError(f"invalid MAC address: {v!r}")
    return v


def load_config(path=None):
    cfg = dict(DEFAULTS)
    if path:
        with open(path, encoding="utf-8") as f:
            cfg.update(json.load(f))
    for k in ("gateway_ip", "victim_ip", "attacker_ip", "monitor_ip"):
        cfg[k] = ipv4(cfg[k])
    for k in ("gateway_mac", "victim_mac", "attacker_mac", "monitor_mac"):
        cfg[k] = mac_address(cfg[k])
    return cfg
