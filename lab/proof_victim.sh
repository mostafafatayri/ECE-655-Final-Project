#!/bin/bash
# usage: bash proof_victim.sh   (start right after proof_attacker.sh)
ping -c 1 -W 1 10.10.10.1 > /dev/null
echo "BEFORE:"; ip neigh show 10.10.10.1
for i in 1 2 3 4 5 6 7 8 9; do
  curl -s -m 2 -d 'user=jad&password=Secret123' http://10.10.10.1/login > /dev/null
  [ $i -eq 5 ] && { echo "DURING:"; ip neigh show 10.10.10.1; }
  sleep 3
done
echo "AFTER:"; ip neigh show 10.10.10.1