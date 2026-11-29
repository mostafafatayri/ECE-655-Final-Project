#!/bin/bash
# MONITOR: one V1 trial; every tool should show a non-zero count
source /media/sf_arp/lab/env.sh
mkdir -p $RAW
bash $LAB/trial.sh E1 V1 none 900
D=$RAW/E1-V1-none-900
echo "--- arpwatch.log"; grep -iE "changed ethernet|flip flop" $D/arpwatch.log | head -3
echo "--- snort.log";    grep '\[112:' $D/snort.log | head -3
echo "--- scapy.jsonl";  head -2 $D/scapy.jsonl
echo "--- parse check"
cd $CODE && python3 -m harness.parse $D V1 --lab-config $LAB/lab_config.json 2>&1 | tail -8
