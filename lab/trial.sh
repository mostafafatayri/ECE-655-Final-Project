#!/bin/bash
# MONITOR:  bash trial.sh <E1|E2|E3> <V1..V5|B1..B5> <none|C1|C2> <n>
source /media/sf_arp/lab/env.sh
EXP=$1; V=$2; C=${3:-none}; N=$4
ID=$(printf '%s-%s-%s-%03d' $EXP $V $C $N); D=$RAW/$ID
hosts_up || exit 1
rm -rf $D; mkdir -p $D
GWM=$(cfg gateway_mac); VICM=$(cfg victim_mac); ATTM=$(cfg attacker_mac)
ATK=30; [ "$V" = V4 ] && ATK=75          # low-rate attack needs a longer window
T0=$(date +%s.%N)
echo "{\"synthetic\": false, \"event\": \"$V\"}" > $D/meta.json
echo "== $ID"
reset_state; sleep 1

case $EXP in
E1)
  tools_start $D $((ATK+35)); loops_start flush; sleep 20
  rs $ATT "sudo bash $REPO/attacks/run_attack.sh $V $ATK" > $D/attack.log 2>&1
  sleep 5 ;;
E2)
  tools_start $D 160; loops_start flush; sleep 20
  case $V in
   B1) rs $VIC "sudo networkctl renew $IF" >/dev/null 2>&1; sleep 15 ;;
   B2) timeout 10 ssh $SSHO lab@$VIC "sudo systemctl reboot" >/dev/null 2>&1; wait_ssh $VIC 40 || { echo "ABORT: victim did not come back"; tools_stop; exit 1; }; loops_start flush; sleep 25 ;;
   B3) # the victim schedules its own reboot first (its IP changes once the MAC does), 45 s later = after the tools stop
       rs $VIC "sudo systemd-run --on-active=45s systemctl reboot >/dev/null 2>&1; sudo systemctl stop systemd-networkd.socket systemd-networkd; sudo ip link set $IF down; sudo ip link set $IF address 02:00:00:0b:03:$(printf %02x $N); sudo ip link set $IF up; sleep 2; sudo ip addr flush dev $IF; sudo ip addr add $VIC/24 dev $IF; sudo ip route replace default via $GW; ping -c4 -W1 $GW" >/dev/null 2>&1
       sleep 15 ;;
   B4) timeout 10 ssh $SSHO lab@$GW "sudo systemctl reboot" >/dev/null 2>&1; wait_ssh $GW 40; wait_host $VIC 30 || { echo "ABORT: victim lost after gateway reboot"; loops_stop; tools_stop; exit 1; }; loops_start flush; sleep 25 ;;
   B5) if command -v nmap >/dev/null; then sudo nmap -sn -PR 10.10.10.0/24 >/dev/null 2>&1
       else sudo python3 -c "from scapy.all import *; srp(Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(pdst='10.10.10.0/24'),timeout=3,verbose=0)"; fi
       sleep 15 ;;
  esac ;;
E3)
  case $C in
   C1) rs $VIC "sudo ip neigh replace $GW lladdr $GWM dev $IF nud permanent" ;;
   C2) rs $VIC "sudo ip neigh replace $GW lladdr $GWM dev $IF nud permanent"
       rs $GW  "sudo ip neigh replace $VIC lladdr $VICM dev $IF nud permanent" ;;
  esac
  rs $ATT "sudo sh -c \"timeout $((ATK+8)) tcpdump -l -A -n -i $IF 'tcp dst port 80 and ether dst $ATTM' 2>/dev/null | grep -ci 'password=Secret123' > /tmp/creds.txt\"" &
  loops_start noflush; sleep 5
  rs $ATT "sudo bash $REPO/attacks/run_attack.sh $V $ATK" > $D/attack.log 2>&1 &
  sleep $((ATK-4)); rs $VIC "ip neigh show $GW" > $D/neigh.txt
  wait; sleep 2
  scp $SSHO lab@$ATT:/tmp/creds.txt $D/creds.txt >/dev/null 2>&1 || echo 0 > $D/creds.txt ;;
esac

loops_stop
[ "$EXP" != E3 ] && tools_stop
reset_state
if [ "$V" = B3 ]; then   # wait for the victim's scheduled reboot: MAC + DHCP address come back
  wait_ssh $VIC 60 || { echo "ABORT: victim did not come back after B3"; exit 1; }
  sleep 10
fi
[ -f $RAW/index.csv ] || echo "trial_id,variant,config,epoch,experiment" > $RAW/index.csv
echo "$ID,$V,$C,$T0,$EXP" >> $RAW/index.csv
printf '   done: pcap=%s arpwatch=%s snort=%s scapy=%s lines\n' \
  "$(sudo tcpdump -nr $D/monitor.pcap 2>/dev/null | wc -l)" "$(wc -l < $D/arpwatch.log 2>/dev/null)" \
  "$(grep -c '\[112:' $D/snort.log 2>/dev/null)" "$(wc -l < $D/scapy.jsonl 2>/dev/null)"
[ "$EXP" = E3 ] && echo "   creds=$(cat $D/creds.txt)  $(cat $D/neigh.txt)"
exit 0
