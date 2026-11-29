#!/bin/bash
# MONITOR:  bash batch.sh e1|e2|e3 <repeats>      (repeats interleave the variants)
source /media/sf_arp/lab/env.sh
mkdir -p $RAW
R=${2:-5}
for n in $(seq 1 $R); do
  case $1 in
    e1) for v in V1 V2 V3 V4 V5; do bash $LAB/trial.sh E1 $v none $n || exit 1; done ;;
    e2) for v in B1 B2 B3 B4 B5; do bash $LAB/trial.sh E2 $v none $n || exit 1; done ;;
    e3) for c in none C1 C2; do for v in V1 V3; do bash $LAB/trial.sh E3 $v $c $n || exit 1; done; done ;;
  esac
done
echo "BATCH $1 FINISHED"
