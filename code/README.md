# code/

All software for the project, in three packages that run in this order: detector, then harness, then analysis.

```
detector/   Scapy ARP spoofing detector, mitigation helper, synthetic test captures, unit tests
harness/    Parsers that turn raw trial folders into validated CSV tables
analysis/   Statistics, tables and figures
arp_config.py   Lab configuration and validators (a reconstruction; see below)
requirements.txt, requirements.lock.txt   Python dependencies
```

Each subfolder has its own README.

## Quick start

```bash
cd code
pip install -r requirements.txt
python -m pytest detector/tests -q                                      # 26 tests
python -m harness.parse_all ../data/raw --out ../data/parsed --lab-config ../lab/lab_config.json
python -m analysis.analysis ../data/parsed --out ../data/results
```

## Notes

- `arp_config.py` is a reconstruction. Its defaults use placeholder MACs and `synthetic: true`. The real addresses are in `../lab/lab_config.json`, passed with `--lab-config`.
- Scapy and pandas are required. Live detection needs root and a capture interface; offline mode only needs a `.pcap`.
- Synthetic fixtures live in `detector/pcaps/OnsynthaticData/` and `analysis/demo/`. They validate the code and are not lab measurements.
