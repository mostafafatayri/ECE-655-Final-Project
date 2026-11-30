# lab/

Setup and automation for the four-VM VirtualBox lab. Everything here runs inside the VMs (repo mounted at `/media/sf_arp/`), except where noted.

| Host | IP | Role |
| --- | --- | --- |
| gateway | 10.10.10.1 | DHCP (dnsmasq) and an HTTP login page (`webapp.py`) |
| victim | 10.10.10.10 | Posts credentials to the gateway every 2 s |
| attacker | 10.10.10.66 | Runs the scripts in `../attacks/` |
| monitor | 10.10.10.99 | Promiscuous sensor: tcpdump, arpwatch, Snort 2, Scapy detector; **runs the trials** |

`HOSTS.md` lists the real MAC addresses.

## Setup (once)

| Script | Runs on | Purpose |
| --- | --- | --- |
| `setup_gateway.sh`, `setup_victim.sh`, `setup_attacker.sh`, `setup_monitor.sh` | each VM | Hostname, static addressing, packages and services for that role |
| `attacker_boot.sh` | attacker | Brings the attacker NIC up at boot |
| `setup_keys.sh` | monitor | SSH keys to the other three VMs |
| `setup_defense.sh` | monitor | Passwordless sudo, real MACs into `lab_config.json`, Snort host table, Scapy baseline (45 s clean run) |
| `fix_gateway.sh`, `fix_lease.sh` | gateway / monitor | DHCP fixes (reserved victim address, 12 h lease so a gateway reboot cannot expire it) |

## Running experiments (on the monitor)

| Script | Purpose |
| --- | --- |
| `env.sh` | Sourced by the others: IPs, SSH helpers, start and stop of the capture tools and the detector, state reset |
| `trial.sh` | One trial: `bash trial.sh <E1\|E2\|E3> <V1..V5\|B1..B5> <none\|C1\|C2> <n>` |
| `batch.sh` | Interleaved batch: `bash batch.sh e1\|e2\|e3 <repeats>` |
| `collect.sh` | Copies the recordings into `data/raw/` |
| `rerun_v5.sh` | Redoes only the five V5 trials |
| `smoke_test.sh` | One V1 trial; every tool should show a non-zero count |
| `loop_victim.sh`, `loop_gateway.sh` | Background traffic generators on the victim and gateway |

## Demo helpers

`demo_live.sh` (three detectors side by side), `demo_mitigation.sh` (detect, mitigate, show before and after), `proof_victim.sh` (before and after ARP entry, pairs with `attacks/proof_attacker.sh`), `test_victim.sh`.

## Config files

- `lab_config.json`: real IPs and MACs, `synthetic: false`.
- `baseline.json`: clean IP-to-MAC baseline loaded by the Scapy detector so every trial starts identically.

## Notes

- Each trial resets state, saves `monitor.pcap`, `arpwatch.log`, `snort.log`, `scapy.jsonl`, `meta.json` and attack or victim evidence into one folder under `~/raw`, which `collect.sh` copies to `data/raw/`.
- The planned B3 (legitimate MAC change) was not completed and is not in the batches.
- The monitor VM's disk was lost after data collection, so these scripts cannot be rerun end to end without rebuilding it.
