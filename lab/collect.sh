#!/bin/bash
# MONITOR: copy raw trials into the repo (shared folder)
mkdir -p /media/sf_arp/data && cp -r $HOME/raw /media/sf_arp/data/ && ls /media/sf_arp/data/raw | wc -l
