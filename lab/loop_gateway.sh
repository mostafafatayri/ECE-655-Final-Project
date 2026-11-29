#!/bin/bash
# runs on the GATEWAY: makes the gateway ARP for the victim now and then
while :; do
  sudo ip neigh flush nud all dev enp0s3
  ping -c1 -W1 10.10.10.10 >/dev/null 2>&1
  sleep 3
done
