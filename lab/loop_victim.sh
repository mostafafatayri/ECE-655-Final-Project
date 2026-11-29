#!/bin/bash
# runs on the VICTIM: normal user traffic (login POST every 2 s); "flush" also forces fresh ARP exchanges
while :; do
  [ "$1" = flush ] && sudo ip neigh flush nud all dev enp0s3
  curl -s -m 2 -d 'user=jad&password=Secret123' http://10.10.10.1/login >/dev/null
  sleep 2
done
