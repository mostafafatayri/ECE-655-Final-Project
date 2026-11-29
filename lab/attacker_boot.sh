#!/bin/bash
nmcli device set eth0 managed no 2>/dev/null
ip link set eth0 up
ip addr flush dev eth0
ip addr add 10.10.10.66/24 dev eth0
ip route replace default via 10.10.10.1 2>/dev/null
sysctl -w net.ipv4.ip_forward=1
systemctl start ssh
echo "attacker ready: $(ip -br addr show eth0)"