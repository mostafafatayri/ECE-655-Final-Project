#!/bin/bash
# (Mostafa fatayri) ChatGpt was used to help me to fully craft this have scripting code
#;  Runs only when explicitly invoked in the Linux lab.
# Usage: VICTIM_HOST=lab@10.10.10.10 VICTIM_IFACE=enp0s3 ./mitigate.sh IP REAL_MAC
set -euo pipefail
[[ $# -eq 2 ]] || { echo "usage: mitigate.sh <gateway_ip> <real_gateway_mac>" >&2; exit 2; }
ip=$1
mac=$2
victim_host=${VICTIM_HOST:-lab@10.10.10.10}
victim_iface=${VICTIM_IFACE:-enp0s3}
[[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || { echo 'invalid IPv4' >&2; exit 2; }
IFS=. read -r a b c d <<< "$ip"
for octet in "$a" "$b" "$c" "$d"; do
  (( 10#$octet <= 255 )) || { echo 'invalid IPv4 octet' >&2; exit 2; }
done
[[ $mac =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || { echo 'invalid MAC' >&2; exit 2; }
first_octet=${mac:0:2}
(( (16#$first_octet & 1) == 0 )) && [[ $mac != 00:00:00:00:00:00 ]] || { echo 'MAC must be unicast' >&2; exit 2; }
[[ $victim_host =~ ^[a-zA-Z0-9_.@-]+$ && $victim_host != -* ]] || { echo 'invalid SSH host' >&2; exit 2; }
[[ $victim_iface =~ ^[a-zA-Z0-9_.:-]+$ && $victim_iface != -* ]] || { echo 'invalid interface' >&2; exit 2; }
remote="sudo -n ip neigh replace $ip lladdr $mac dev $victim_iface nud permanent"
if [[ ${DRY_RUN:-0} == 1 ]]; then
  printf 'DRY_RUN ssh %s %s\n' "$victim_host" "$remote"
else
  exec ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 "$victim_host" "$remote"
fi

