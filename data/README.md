# data/

Real measurements from the VM lab, and everything derived from them. Nothing here is synthetic. Synthetic fixtures live in `code/detector/pcaps/` and `code/analysis/demo/`.

```
raw/       One folder per trial (75) plus index.csv
parsed/    Validated tables built from raw/ (trials.csv, e2.csv, e3.csv, data_quality.json)
results/   Final tables T1 to T4, figures F1 and F2, NOTES.md, manifest.json
```

## raw/

Folder names are `<experiment>-<condition>-<config>-<repeat>`, for example `E1-V2-none-003`.

| Experiment | Trials | Content |
| --- | --- | --- |
| E1 `E1-V1..V5-none-001..005` | 25 | Attack detection and latency |
| E2 `E2-B1,B2,B4,B5-none-001..005` | 20 | Benign events for false alarms (B3 not recorded) |
| E3 `E3-V1,V3-none,C1,C2-001..005` | 30 | Static ARP: no entry, C1 (victim) and C2 (victim and gateway) |

A trial folder holds `monitor.pcap`, `arpwatch.log`, `snort.log`, `scapy.jsonl`, `scapy_stats.json`, `meta.json`, plus `attack.log` for attacks. E3 folders also hold `creds.txt` (a count of captured dummy-password packets) and `neigh.txt` (the victim's neighbour table). Raw data is never edited by the parsers.

## parsed/

`data_quality.json` records the source, row counts (75 trials, 60 E2 rows, 30 E3 rows, E4, E5 and restoration = 0), excluded trials and parser issues (none).

## results/

| File | Content |
| --- | --- |
| `T1_detection.csv` | Detection rate per variant and tool (Wilson 95% CI) |
| `T2_latency.csv` | Median and p95 latency, detected trials only |
| `T1_T2_combined.csv` | T1 and T2 together |
| `T3_false_alarms.csv` | False-alarm rate per benign event and tool |
| `T4_static_arp.csv` | Attack success and neighbour-entry changes for none, C1 and C2 |
| `F1_detection_none.*`, `F2_latency_none_V1..V5.*` | Figures (png and pdf) |
| `NOTES.md` | Counting rules and caveats |
| `manifest.json` | List of generated tables; `synthetic: false` |

Regenerate with the commands in `code/README.md`.

## Not covered

E4 (CPU and memory), E5 (service impact), restoration time and benign event B3 have no real data. Each condition has 5 trials.
