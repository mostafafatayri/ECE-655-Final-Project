# attacks/

Attack scripts that run on the **attacker VM** (10.10.10.66). The repo folder is mounted in the VM at `/media/sf_arp/`, so the scripts are called from there. They are used only in the isolated lab network.

| File | What it does |
| --- | --- |
| `run_attack.sh` | Entry point: `sudo bash run_attack.sh V1\|V2\|V3\|V4\|V5 <seconds>`. Enables IP forwarding, prints a start and end epoch time, and runs the chosen variant. |
| `gratuitous.py` | V3: sends an unsolicited broadcast ARP reply claiming the gateway IP, once per second. |
| `lowrate.py` | V4: sends one forged reply to the victim every `gap` seconds (the experiments use 30 s). |
| `randmac.py` | V5 fallback: two-way poisoning using a randomized source MAC, used if `arpspoof` fails after the MAC change. |
| `proof_attacker.sh` | Demo helper: starts a packet capture for the dummy password, runs a V1 attack, and shows what the attacker captured. Start it first, then run `lab/proof_victim.sh` on the victim. |

## Attack variants

| ID | Variant | How |
| --- | --- | --- |
| V1 | Two-way poisoning | `arpspoof` poisons the victim and the gateway |
| V2 | One-way poisoning | `arpspoof` poisons only the victim |
| V3 | Gratuitous | `gratuitous.py` |
| V4 | Low-rate | `lowrate.py`, one forged reply every 30 s |
| V5 | Randomized MAC | Two-way poisoning from a random MAC; the IPv4 address is restored after the link bounce |

E1 and E3 trials run V1 to V3 and V5 for 30 s and V4 for 75 s (see `lab/trial.sh`).

## Notes

- Interface name `enp0s3` and the lab IPs and MACs are hard-coded for our VirtualBox lab.
- `arpspoof` (from dsniff) crashed in early V5 trials when the NIC lost its IPv4 address after a MAC change. `run_attack.sh` now restores the address and falls back to `randmac.py`.
- Do not run these against any network you do not own.
