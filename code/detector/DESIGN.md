# Scapy ARP Spoofing Detector

## Purpose

The detector monitors ARP traffic for changed IP-to-MAC mappings and other signs
of possible ARP poisoning. The same rules process generated captures, recordings
from the lab, and live traffic. Active probing and automatic mitigation are
available in live mode.

## Baseline

Without a saved baseline, the detector learns the first mapping it sees for each
sender IP during a 30-second clean learning period. Requests and replies can
supply mappings. A sender address of `0.0.0.0` is not treated as an ownership claim.

The baseline must be collected before an attack and checked against the host
inventory. A forged first claim during learning can be accepted, so the baseline
is only trustworthy if its source is clean.

`--save-baseline` saves the mappings in JSON when learning finishes. There must
be an ARP packet at or after the 30-second boundary, measured from the first valid
ARP packet. A shorter capture is not saved as a completed baseline. Loading a
file with `--baseline` skips learning and gives repeated trials the same starting
mappings.

Existing mappings are never replaced by conflicting claims. After learning, a
previously unknown sender IP can still be learned from a reply. Its first reply
skips R1-R4, although R5 is checked first. This means first-seen ownership of an
address absent from the clean baseline is not independently verified.

## Detection rules

R1-R3 inspect replies. Requests support baseline learning and request/reply matching.

| Rule | Condition | Intended use | Limitation or possible false alarm |
| --- | --- | --- | --- |
| R1 | A known non-gateway IP is advertised with a different MAC. | Detect changed host mappings, including victim impersonation. | A NIC replacement can trigger it. Request-only poisoning is not checked by this rule. |
| R2 | The known gateway IP is advertised with a different MAC. | Detect gateway impersonation, including low-rate attempts. | A gateway replacement can trigger it. Claims using the expected MAC do not trigger it. |
| R3 | One MAC has claimed at least two IPs outside the mappings attributed to it. | Detect patterns such as two-way poisoning. | One-way poisoning may involve only one foreign IP. Known aliases are excluded; new aliases are subject to the first-seen learning policy. |
| R4 | A reply has no matching request within the previous 5 seconds. | Identify unsolicited and gratuitous replies. | Legitimate announcements or missed requests can trigger it. Forged replies within a matching request window can avoid it. |
| R5 | More than 20 replies occur within 2 seconds across the observed segment. | Identify high reply rates. | Busy legitimate traffic can trigger it. Low-rate attacks can stay below the threshold. |

Gateway changes produce R2 rather than also producing R1. R3 keeps claim history
throughout a run; restart the detector between independent trials. R4 matches the
requester IP, requested IP and requester MAC against the reply. One request can
match several replies within its time window. R5 is a global rate threshold, not
proof that a particular sender is attacking.

The default cool-down is one second per `(rule, IP, MAC)`. Different rules can
still flag the same packet, so alert counts are not counts of independent attacks.

## Synthetic testing and real lab traffic

In offline mode, `detector.py` reads a capture file without sending packets.
The file may contain synthetic traffic or recordings from the real lab. Capture
timestamps drive the learning period, request matching, reply window and
cool-down. Out-of-order ARP timestamps are rejected.

`make_test_pcaps.py` generates six development scenarios: clean traffic, two-way
poisoning, gratuitous poisoning, low-rate poisoning, a legitimate MAC change,
and a reply burst. The tests check the expected rule behavior. The legitimate
MAC-change scenario demonstrates a known heuristic false positive.

In live mode, the detector captures ARP on the chosen monitor interface and uses
the monitor's wall clock. The gateway IP, baseline and interface must match the
actual VM lab. The monitor must receive the relevant frames; unicast traffic on
a switched network requires an appropriate capture or mirroring setup.

`make_load_pcaps.py` generates controlled traffic for E4 overhead experiments.
These synthetic packets are also useful in the real lab, where they are replayed
at specified rates.

## Active probing

When R1 or R2 finds a conflicting mapping in live mode, a probe broadcasts an ARP
request for that IP and collects replies. Probing is enabled by default in live
mode and can be disabled with `--no-probe`.

The alert's `verified` field has three possible values:

- `true`: at least two distinct MAC addresses replied for the requested IP.
- `false`: exactly one MAC address replied.
- `null`: verification was unavailable or inconclusive, including offline mode,
  disabled probing, no replies, a probe error or a full pending queue.

Multiple responders confirm an address conflict, not necessarily malicious
intent. One responder does not prove that a change is legitimate: the real host
may be silent or its response may have been suppressed. Probe results never
replace the baseline.

A separate worker performs probes so packet handling can continue. At most 32
candidates are pending, including any currently being verified. Additional
candidates are logged without verification and counted in `probes_deferred`.
Identical pending candidates are combined, and recent results are cached per IP
for the cool-down interval.

The analysis reports all R1-R5 heuristic alerts separately from probe-confirmed
R1/R2 conflicts. These are two decision policies of the same detector. Any
reduction in false alarms must be considered alongside attacks that fail to
receive confirmation. Offline replay cannot establish live probe performance.

## Logs and measurements

Each alert is written as a JSON line with its rule, claimed IP and MAC, expected
MAC, verification result, and two timestamps:

- `observed_ts`: when the packet was handled, or its capture time offline.
- `ts`: when the alert was produced in live mode, or its capture time offline.

Live R1/R2 timestamps include time spent waiting for verification. Probe results
can finish out of order, so the parser selects the earliest qualifying timestamp
rather than assuming the first log line is the earliest alert.

For E1, attack onset is the first foreign gateway claim in the monitor's capture,
using the real gateway MAC as the reference. Text-tool logs are stamped on that
same monitor. Detection rate and latency are reported separately; missed attacks
have no latency value. An offline latency of zero means that a rule fired on the
first forged packet, not that processing took no time.

`bench_offline.py` measures processing speed, CPU time and peak process memory
using packets already loaded into memory. It excludes file decoding and live
capture. These development measurements are kept separate from live VM results.

`--stats` counts ARP packets reaching the handler. It does not directly measure
loss before the handler. Live overhead evaluation also requires the replay count,
capture-drop statistics and accounting for background traffic.

## Mitigation

Automatic mitigation is optional. With `--mitigate`, a probe-confirmed R2 alert
launches the configured helper with the gateway IP and baseline MAC. Following
a successful launch, no additional helper is launched during that detector run.

`mitigate.sh` uses SSH to install a permanent gateway neighbour entry on the
victim. It requires a trusted SSH host-key entry, passwordless authentication,
noninteractive sudo permission, and the correct victim interface. Host-key
verification remains enabled.

`MITIGATION_STARTED` means the helper was launched, not that repair succeeded.
The helper's exit status and the victim's neighbour entry are checked separately.
Lifecycle messages do not count as detection alerts or false alarms.

`measure_restore.py` checks for the expected gateway IP and MAC. Restoration
measurements must identify their starting event: first alert, mitigation launch
or start of polling. SSH and the default 100 ms polling interval add delay. A
previously observed poisoned entry is needed to distinguish restoration from an
entry that was already correct.

Victim-only pinning does not protect the gateway's neighbour cache. Permanent
entries must be reset between experiments according to the configuration under test.

## Evaluation limits

Synthetic tests check behavior against known packet sequences. Live experiments
are needed to evaluate capture visibility, real host behavior, probe responses,
SSH mitigation and service impact. Synthetic and mocked results are reported
separately from measured lab results.

This implementation is intended for bounded experiments in an isolated IPv4 LAN.
It does not authenticate ARP or inspect IPv6 Neighbor Discovery. Baseline and
claim-history state can grow as new identities appear; indefinite operation under
identity floods is outside its evaluation.

For request-window sensitivity, `analysis/sensitivity.py` compares TTL values of
1, 5 and 10 seconds with other settings unchanged. It reports alert counts and
first-alert timestamps for the supplied capture. Those counts are not detection rates.

## Implementation disclosure
In the implementation , AI was used in helping in the debugging , and implementing when we got stuck on certain issues, we stated when and were ai was used for the help .

