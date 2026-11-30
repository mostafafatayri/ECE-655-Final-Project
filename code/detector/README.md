# code/detector/

The Scapy ARP spoofing detector. Design details and rule limitations are in `DESIGN.md`.

| File | Purpose |
| --- | --- |
| `detector.py` | The detector. Modes: `live <interface>` and `offline <pcap>` |
| `mitigate.sh` | Helper that installs a permanent gateway entry on the victim over SSH |
| `tests/test_detector.py` | Unit tests on generated packet sequences (26 tests) |
| `make_test_pcaps.py` | Writes six synthetic offline scenarios (clean, two-way, gratuitous, low-rate, benign MAC change, burst) |
| `make_load_pcaps.py` | Writes synthetic load captures (1000 packets each by default) |
| `bench_offline.py` | Development-only speed benchmark on a Mac; not comparable to live lab results |
| `pcaps/OnsynthaticData/` | The generated synthetic captures |

## How it works

1. Learns a baseline of IP-to-MAC pairs in a 30 s clean window, or loads a saved one (`--baseline`) so each trial starts identically. Existing mappings are never overwritten by a conflicting claim.
2. Rules:

| Rule | Alert when |
| --- | --- |
| R1 | A known non-gateway IP is claimed with a new MAC |
| R2 | The gateway IP is claimed with a MAC other than the real one |
| R3 | One MAC claims at least two IPs mapped to other MACs |
| R4 | A reply has no matching request in the previous 5 s |
| R5 | More than 20 replies in a 2 s window |

3. In live mode an R1 or R2 alert triggers a broadcast ARP probe. Two or more distinct responders give `verified: true`, one gives `false`, and none is inconclusive.
4. With `--mitigate`, only a verified R2 alert runs `mitigate.sh`.

## Usage

```bash
python -m detector.detector offline capture.pcap --baseline ../lab/baseline.json --out alerts.jsonl
sudo python -m detector.detector live enp0s3 --baseline ../lab/baseline.json --out alerts.jsonl --mitigate detector/mitigate.sh
python -m detector.detector --help
```

Offline mode never sends probes and rejects `--mitigate`, so offline alerts are never verified. Output is one JSON object per alert (`.jsonl`).

## Limitations

A forged claim during the learning window can poison the baseline. R1 and R2 can fire on legitimate NIC or gateway replacement. Claims that use the expected MAC are not caught by R2. Probe confirmation can disagree with a real attack (single responder in V2 and V4 trials).
