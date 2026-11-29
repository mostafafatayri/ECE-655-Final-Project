#!/bin/bash
# MONITOR: redo only the five V5 trials of E1
source /media/sf_arp/lab/env.sh
rm -rf $RAW/E1-V5-none-*
grep -v "^E1-V5-none-" $RAW/index.csv > $RAW/index.new && mv $RAW/index.new $RAW/index.csv
for n in 1 2 3 4 5; do bash $LAB/trial.sh E1 V5 none $n || exit 1; done
echo "V5 RERUN FINISHED"
