#!/bin/bash
# MONITOR: give the DHCP lease 12 h so a gateway reboot cannot expire the victim's address
source /media/sf_arp/lab/env.sh
rs $GW 'f=$(grep -l "^dhcp-range" /etc/dnsmasq.conf /etc/dnsmasq.d/* 2>/dev/null | head -1); echo "file=$f"; sudo sed -i "s/^\(dhcp-range=[^,]*,[^,]*\),[^,]*$/\1,12h/" $f; grep dhcp-range $f; sudo systemctl restart dnsmasq; sleep 2; systemctl is-active dnsmasq'
