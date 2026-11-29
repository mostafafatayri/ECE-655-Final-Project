# Analysis notes

Results derived from supplied measurements; inspect data_quality.json before reporting.

- Proportions: Wilson 95% intervals. Missing files and invalid trials are excluded and counted.
- Latency: median and 95th percentile; detected trials only. P95 uses linear interpolation.
- CPU/memory: average samples within each repetition, then t interval across repetitions.
- scapy = all R1-R5 heuristic alerts; scapy_confirmed = R1/R2 with verified=true only.
- A false probe result means one responder, not proof of safety. No reply is inconclusive.
- arpwatch new-station messages and detector lifecycle events are not alarms.
- Overlapping confidence intervals are not a formal hypothesis test.
- Empty latency or RTT means unavailable, never zero. No forwarding may have 100% ping loss.
- Inspect sample counts; E1 targets 30 trials/cell; E4 and E5 target 10 repetitions/cell.
- Scapy processed-loss is relative to sent replay ARP only; kernel drops are tcpdump-specific.
