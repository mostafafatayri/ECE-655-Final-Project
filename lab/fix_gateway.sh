#!/bin/bash
VMAC=08:00:27:15:c4:28
cat > /etc/dnsmasq.d/arp.conf <<EOT
port=0
interface=enp0s3
bind-dynamic
dhcp-range=10.10.10.100,10.10.10.150,120s
dhcp-host=$VMAC,10.10.10.10
dhcp-option=3,10.10.10.1
EOT
dnsmasq --test
mkdir -p /etc/systemd/system/dnsmasq.service.d
cat > /etc/systemd/system/dnsmasq.service.d/override.conf <<EOT
[Unit]
After=systemd-networkd-wait-online.service
Wants=systemd-networkd-wait-online.service
[Service]
Restart=on-failure
RestartSec=3
EOT
[ -f /home/lab/webapp.py ] || cp /media/sf_arp/lab/webapp.py /home/lab/webapp.py
cat > /etc/systemd/system/webapp.service <<EOT
[Unit]
Description=Lab login page
After=network.target
[Service]
ExecStart=/usr/bin/python3 /home/lab/webapp.py
Restart=always
[Install]
WantedBy=multi-user.target
EOT
systemctl daemon-reload
systemctl enable dnsmasq webapp
systemctl restart dnsmasq webapp
sleep 2
echo "dnsmasq: $(systemctl is-active dnsmasq)   webapp: $(systemctl is-active webapp)"