# Comparative Evaluation of ARP Spoofing Detection and Mitigation Techniques in a Switched LAN

EECE 655 Internet Security, American University of Beirut (Prof. Imad H. Elhajj), Fall 2026
Authors: Mostafa Fatayri, Jad Eido

This repository holds the code, lab scripts, raw trial data and results for our final project. We compare four ways of handling ARP spoofing in an isolated virtual switched LAN:

| Method | Type | Notes |
| --- | --- | --- |
| arpwatch | Detection | Alerts on changed IP-to-MAC pairings |
| Snort 2 `arpspoof` preprocessor | Detection | Alerts against a configured host table (gid 112) |
| Custom Scapy detector (this repo) | Detection and optional mitigation | Rules R1 to R5, active ARP probe, mitigation only on a verified gateway conflict |
| Static ARP entries | Prevention | Permanent neighbour entry on the victim (C1) or on victim and gateway (C2) |

Detectors are judged by detection rate, detection latency and false alarms. Static ARP is judged by whether the attack succeeds.

## Headline results (real VM lab, n = 5 per condition)

- **Detection (E1):** arpwatch, Snort and the Scapy detector each raised an alert in 5/5 trials for all five attack variants (Wilson 95% CI 56.6% to 100%).
- **Latency:** the Scapy detector had the lowest median first-alert latency in V1, V3, V4 and V5 and the highest in V2 (1,743 ms vs 356 ms arpwatch and 883 ms Snort). Snort and arpwatch latencies include output buffering, so the comparison is not like-for-like. See `data/results/T1_T2_combined.csv`.
- **Probe confirmation:** the Scapy detector raised an alert in every trial, but its active probe confirmed a conflict (two or more responders) in only 5/5 (V1), 1/5 (V2), 4/5 (V3), 0/5 (V4) and 5/5 (V5) trials. Automatic mitigation fires only on a confirmed conflict.
- **False alarms (E2):** 0/5 per tool for each benign event B1, B2, B4 and B5 (upper 95% bound 43.4%).
- **Static ARP (E3):** without protection V1 and V3 succeeded in 5/5 trials. With C1 or C2, 0/5 attacks succeeded and the victim's gateway entry never changed.

## What was not done

Stated plainly so reviewers do not look for it:

- Five repetitions per condition, not the planned 30. Confidence intervals are wide.
- B3 (legitimate MAC change) was not completed, so there is no real-lab false-alarm result for it. The synthetic validation shows rule R1 flagging it by design.
- E4 (CPU and memory overhead under load), E5 (service impact) and restoration-time measurements have **no real data** (`data/parsed/data_quality.json` shows `e4 = 0`, `e5 = 0`, `restoration = 0`).
- Automatic mitigation was implemented but its timed response was not measured.
- Static ARP was tested against V1 and V3 only.
- The monitor VM's disk was corrupted late in the project. All reported results were collected before that. Any detector demo afterwards is a replay of recorded pcaps.

## Repository layout

- `attacks/`: attack scripts run on the attacker VM (`run_attack.sh`, `randmac.py`, `lowrate.py`, `gratuitous.py`)
- `lab/`: lab setup and trial automation (`setup_*.sh`, `env.sh`, `trial.sh`, `batch.sh`, `collect.sh`, demo scripts)
- `code/detector/`: Scapy detector, rules, mitigation helper, synthetic pcap generators, unit tests, `DESIGN.md`
- `code/harness/`: parsers for raw trial folders (`parse_all.py`, `e_parsers.py`, `tsline.py`)
- `code/analysis/`: statistics and figures (`analysis.py`, `analysis.ipynb`)
- `code/arp_config.py`: config validators (see the notes for reviewers)
- `data/raw/`: one folder per real trial (75): E1 attacks, E2 benign events, E3 static ARP
- `data/parsed/`: validated CSV tables derived from `data/raw`, plus `data_quality.json`
- `data/results/`: final tables (T1 to T4), figures (F1, F2) and `NOTES.md`
Each main folder has its own README with details.

`code/analysis/demo/` and `code/detector/pcaps/OnsynthaticData/` contain **synthetic** data used only to validate the detector and test the pipeline. They are not lab measurements. Slides and the report keep them separate from the real results.

## Lab setup

Four Ubuntu VMs in VirtualBox on one internal network (`arpnet`, 10.10.10.0/24). Only the monitor accepts promiscuous traffic; the others are set to `deny`.

| Host | IP | MAC | Role |
| --- | --- | --- | --- |
| gateway | 10.10.10.1 | 08:00:27:1c:5e:35 | DHCP and HTTP login page |
| victim | 10.10.10.10 | 08:00:27:15:c4:28 | Posts credentials to the gateway every 2 s |
| attacker | 10.10.10.66 | 08:00:27:6e:6e:b4 | arpspoof and Scapy attacks |
| monitor | 10.10.10.99 | 08:00:27:19:02:b1 | tcpdump, arpwatch, Snort 2, Scapy detector |

The repository folder is shared into each VM at `/media/sf_arp/`. `lab/setup_*.sh` configure each host and `lab/setup_defense.sh` writes the real MACs into `lab/lab_config.json`, sets the Snort host table and records the Scapy baseline (`lab/baseline.json`).

### Experiments

| ID | What | Conditions |
| --- | --- | --- |
| E1 | Detection and latency | V1 two-way, V2 one-way, V3 gratuitous, V4 low-rate (one forged reply per 30 s), V5 random MAC; 5 trials each |
| E2 | False alarms | B1 DHCP renewal, B2 victim reboot, B4 gateway reboot, B5 ARP scan; 5 trials each |
| E3 | Static ARP | V1 and V3 with no entry, C1 and C2; 5 trials each |

Definitions: attack onset T0 is the first ARP packet in the monitor capture that claims the gateway IP with a MAC other than the gateway's. Latency is a tool's first alert minus T0, on the monitor's clock. Rates use Wilson 95% intervals; latency is the median and p95 over detected trials only.

Run a trial on the monitor host (as in `lab/batch.sh`):

```bash
bash lab/trial.sh <E1|E2|E3> <V1..V5|B1..B5> <none|C1|C2> <n>
bash lab/batch.sh e1|e2|e3 <repeats>
bash lab/collect.sh        # copies recordings into data/raw
```

## The Scapy detector

Source: `code/detector/detector.py`; design notes: `code/detector/DESIGN.md`.

1. It learns a baseline of IP-to-MAC pairs during 30 s of clean traffic, or loads a saved one so every trial starts identically.
2. Rules R1 to R5 flag conflicting host mappings (R1), a conflicting gateway mapping (R2), one MAC claiming two or more foreign IPs (R3), replies without a request in the previous 5 s (R4), and more than 20 replies in 2 s (R5).
3. In live mode an R1 or R2 alert triggers a broadcast ARP probe. Two or more distinct responders mark the alert `verified: true`; one responder is `false`; none is inconclusive.
4. With `--mitigate`, only a verified R2 alert starts `code/detector/mitigate.sh`, which installs a permanent gateway entry on the victim.

```bash
cd code
python -m detector.detector offline path/to/trial/monitor.pcap --baseline ../lab/baseline.json --out alerts.jsonl
sudo python -m detector.detector live enp0s3 --baseline ../lab/baseline.json --out alerts.jsonl [--mitigate detector/mitigate.sh]
```

Offline mode never sends probes, so offline runs have no verified alerts.

## Reproduce the results

Requires Python 3.10+ with Scapy, pandas, numpy and matplotlib (`code/requirements.txt`).

```bash
cd code
pip install -r requirements.txt

# 1. unit tests for the detector (synthetic packet sequences)
python -m pytest detector/tests -q

# 2. parse the raw trial folders into validated tables
python -m harness.parse_all ../data/raw --out ../data/parsed --lab-config ../lab/lab_config.json

# 3. compute tables and figures
python -m analysis.analysis ../data/parsed --out ../data/results
```

Step 3 regenerates `T1_detection.csv`, `T2_latency.csv`, `T1_T2_combined.csv`, `T3_false_alarms.csv`, `T4_static_arp.csv` and the F1/F2 figures; `T1_T2_combined.csv` is byte-identical to the committed copy. Check `data/parsed/data_quality.json` first: it lists row counts, excluded trials and parser issues (none for the 75 real trials). `code/analysis/analysis.ipynb` walks through the same pipeline, but **it points at the synthetic demo folder by default**. Change its `parsed` path to `../data/parsed` for the real numbers.

Counting rules (`data/results/NOTES.md`): `scapy` counts any R1 to R5 alert; `scapy_confirmed` counts R1/R2 with `verified: true` only. arpwatch "new station" messages and detector lifecycle lines are not alarms. A missing log is unavailable evidence, not a successful clean trial.

Each real trial folder in `data/raw/` holds `monitor.pcap`, `arpwatch.log`, `snort.log`, `scapy.jsonl`, `scapy_stats.json`, `meta.json`, and (for attacks) `attack.log`. E3 folders hold `creds.txt` (a count of captured dummy-password packets, never real credentials) and `neigh.txt` (the victim's neighbour table).

## Notes for reviewers

- `code/arp_config.py` is a reconstruction. Its defaults use placeholder MACs and `synthetic: true`. The real MACs are in `lab/lab_config.json`, which the parser reads through `--lab-config`.
- `lab/baseline.json` is the clean baseline for the real lab (gateway and victim only).
- V5 was rerun after a fix: `arpspoof` crashed when the NIC lost its IPv4 address after a MAC change, so `attacks/run_attack.sh` restores the address and falls back to `attacks/randmac.py`. Early V5 trials with no attack packets were excluded and rerun (`lab/rerun_v5.sh`).
- The dataset has zero parser issues, and offline replay of the raw pcaps reproduced all 75 parsed latency entries.

## AI assistance disclosure

AI tools were used in this project, as the course requires us to disclose:

- **ChatGPT / Codex:** detector, mitigation helper, parsers, analysis code and documentation (Mostafa). Function-level notices in the code mark generated work.
- **Claude (Anthropic):** lab and attack scripts, troubleshooting, report corrections and additions, and presentation and demo preparation (Jad).

Conversation links: TODO paste the shared conversation links for ChatGPT and Claude here.

## Contributions

- **Mostafa Fatayri:** Scapy detector, mitigation helper, synthetic validation, trial-data parsers and the analysis pipeline.
- **Jad Eido:** VM lab setup, security-tool configuration, attack execution and collection of the real trial data.

Both authors contributed to the interpretation of results and to the report and slides.

## References

[1] D. C. Plummer, RFC 826, 1982. [2] S. Cheshire, RFC 5227, 2008. [3] Z. Trabelsi and W. El-Hajj, "On investigating ARP spoofing security solutions," Int. J. Internet Protocol Technol., 2010. [4] A. M. AbdelSalam et al., "An automated approach for preventing ARP spoofing attack using static ARP entries," IJACSA, 2014. [5] A. A. Galal et al., "A new approach for detecting and mitigating ARP poisoning," IJACSA, 2022. Full references are in the report.