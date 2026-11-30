# code/harness/

Turns the raw trial folders in `data/raw/` into validated CSV tables. It never modifies the raw data.

| File | Purpose |
| --- | --- |
| `parse_all.py` | Entry point. Reads `index.csv`, picks the parser for each trial and writes `trials.csv`, `e2.csv`, `e3.csv`, `e4.csv`, `e5.csv`, `restoration.csv` and `data_quality.json` |
| `parse.py` | E1 parser: finds attack onset T0 in `monitor.pcap`, then reads the arpwatch, Snort and Scapy logs and computes first-alert latency |
| `e_parsers.py` | Parsers for E2 (false alarms), E3 (captured-password counts and the victim's neighbour entry), E4 and E5 |
| `tsline.py` | Stamps tool output with the monitor's epoch clock so alert times can be compared |
| `replay_offline.py` | Re-runs the detector over recorded pcaps into a separate derived folder (used to cross-check the timing) |
| `measure_restore.py`, `sample_proc.py` | Restoration-time and CPU/memory sampling helpers. No real data was collected with them |
| `make_demo_data.py` | Writes synthetic demo fixtures for the notebook. Mock values, not findings |

## Usage

```bash
cd code
python -m harness.parse_all ../data/raw --out ../data/parsed --lab-config ../lab/lab_config.json
```

Optional flags: `--strict` (fail on any parser issue) and `--include-confirmed` (add the probe-confirmed Scapy column).

## Definitions

- T0: the first ARP packet in the monitor capture that claims the gateway IP with a MAC other than the real gateway MAC.
- Latency: a tool's first alert time minus T0, on the monitor's clock. Snort and arpwatch times include output buffering.
- A present but empty log is a non-detection; a missing log is unavailable evidence and is excluded and counted.
- arpwatch "new station" messages and detector lifecycle events are not alarms.

Check `data/parsed/data_quality.json` after each run: it reports row counts and parser issues. For the real dataset it shows 75 trials, 60 E2 rows, 30 E3 rows and no issues.
