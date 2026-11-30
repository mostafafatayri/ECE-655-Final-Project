#!/bin/bash
# MONITOR: arpwatch, Snort and the Scapy detector alert side by side in ONE window. Ctrl+C stops all three.
source /media/sf_arp/lab/env.sh
stop() { sudo pkill -f '[a]rpwatch -d -u root'; sudo pkill -f '[s]nort -q -A console'; sudo pkill -INT -f '[d]etector.detector live'; exit 0; }
trap stop INT TERM
sudo ip link set $IF promisc on
sudo sh -c ": > /tmp/arp.dat; chmod 666 /tmp/arp.dat"
echo "Listening on $IF ...  (Ctrl+C to stop)"
(sudo arpwatch -d -u root -i $IF -f /tmp/arp.dat 2>&1 | grep --line-buffered -iE "changed ethernet|flip flop" | sed -u 's/^/[arpwatch] /') &
(sudo stdbuf -oL snort -q -A console -c /etc/snort/arp.conf -i $IF 2>&1 | grep --line-buffered '\[112:' | sed -u 's/^\(.\{140\}\).*/\1/; s/^/[snort]    /') &
(cd $CODE && sudo env PYTHONPATH=$CODE python3 -m detector.detector live $IF --baseline $BASE --out - 2>&1 | grep --line-buffered '"rule"' | sed -u 's/^\(.\{140\}\).*/\1/; s/^/[scapy]    /') &
wait
