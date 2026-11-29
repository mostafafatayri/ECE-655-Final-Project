#!/bin/bash
# MONITOR: demo for the video - Scapy detects V1, fixes the victim's cache, shows before/during/after
source /media/sf_arp/lab/env.sh
GWM=$(cfg gateway_mac)
reset_state; loops_start flush; sleep 8
echo "VICTIM BEFORE: $(rs $VIC ip neigh show $GW)"
rs $ATT "sudo bash $REPO/attacks/run_attack.sh V1 40" >/dev/null 2>&1 &
(cd $CODE && sudo env HOME=$HOME PYTHONPATH=$CODE python3 -m detector.detector live $IF --baseline $BASE \
   --mitigate $CODE/detector/mitigate.sh --out /tmp/demo_alerts.jsonl --duration 35) &
sleep 20; echo "VICTIM DURING/AFTER MITIGATION: $(rs $VIC ip neigh show $GW)"
wait; loops_stop; echo "alerts:"; cut -c1-160 /tmp/demo_alerts.jsonl | head -6; reset_state
