#!/bin/bash
# MONITOR, once:  bash /media/sf_arp/lab/setup_defense.sh
source /media/sf_arp/lab/env.sh
echo "== 1. passwordless sudo on all VMs"
for h in $VIC $GW $ATT; do
  rs $h "echo lab | sudo -S -p '' sh -c \"echo 'lab ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/lab; chmod 440 /etc/sudoers.d/lab\"" && echo "  $h ok"
done
echo 'lab ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/lab >/dev/null; sudo chmod 440 /etc/sudoers.d/lab

echo "== 2. real MAC addresses"
GWM=$(mac_of $GW); VICM=$(mac_of $VIC); ATTM=$(mac_of $ATT); MONM=$(cat /sys/class/net/$IF/address)
echo "  gateway $GWM  victim $VICM  attacker $ATTM  monitor $MONM"
python3 - "$GWM" "$VICM" "$ATTM" "$MONM" <<PY
import json,sys
g,v,a,m=sys.argv[1:5]
json.dump(dict(synthetic=False,gateway_ip="$GW",victim_ip="$VIC",attacker_ip="$ATT",monitor_ip="10.10.10.99",
  gateway_mac=g,victim_mac=v,attacker_mac=a,monitor_mac=m),open("$LAB/lab_config.json","w"),indent=2)
PY
cat $LAB/lab_config.json
[ "$GWM" = "$ATTM" ] && echo "!! gateway and attacker MAC are identical - fix before continuing"

echo "== 3. tools present?"
for t in arpwatch snort tcpdump nmap stdbuf sshpass; do command -v $t >/dev/null && echo "  $t ok" || echo "  $t MISSING"; done
python3 -c "import scapy; print('  scapy', scapy.__version__)" || echo "  scapy MISSING (sudo apt install python3-scapy)"
sudo python3 -c "import scapy" 2>/dev/null && echo "  scapy ok for root" || echo "  scapy MISSING for root"
[ -s $CODE/arp_config.py ] && echo "  arp_config.py ok ($(wc -c < $CODE/arp_config.py) bytes)" || echo "  !! $CODE/arp_config.py is EMPTY - copy code/arp_config.py.fallback over it"

echo "== 4. Snort: put the real MACs in /etc/snort/arp.conf and validate"
sudo sed -i '/^preprocessor arpspoof_detect_host/d' /etc/snort/arp.conf
echo "preprocessor arpspoof_detect_host: $GW $GWM"  | sudo tee -a /etc/snort/arp.conf >/dev/null
echo "preprocessor arpspoof_detect_host: $VIC $VICM" | sudo tee -a /etc/snort/arp.conf >/dev/null
grep -n arpspoof /etc/snort/arp.conf
sudo snort -T -c /etc/snort/arp.conf -i $IF 2>&1 | grep -iE "successfully validated|error|fatal" | head -5

echo "== 5. clean Scapy baseline (45 s, no attacker running)"
reset_state; loops_start flush
(cd $CODE && sudo env PYTHONPATH=$CODE python3 -m detector.detector live $IF --save-baseline $BASE --no-probe \
   --out /tmp/baseline_run.jsonl --duration 45 > /tmp/baseline.stdout 2>&1)
loops_stop
echo "  baseline.json:"; cat $BASE 2>/dev/null || echo "  !! no baseline saved, see /tmp/baseline.stdout"
