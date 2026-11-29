#!/bin/bash
set -e
VMAC=$1
hostnamectl set-hostname gateway
echo 'network: {config: disabled}' > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
rm -f /etc/netplan/*.yaml
cat > /etc/netplan/01-arp.yaml <<'EOT'
network:
  version: 2
  renderer: networkd
  ethernets:
    enp0s3:
      dhcp4: no
      addresses: [10.10.10.1/24]
EOT
chmod 600 /etc/netplan/01-arp.yaml
cat > /etc/dnsmasq.d/arp.conf <<EOT
port=0
interface=enp0s3
bind-interfaces
dhcp-range=10.10.10.100,10.10.10.150,120s
dhcp-host=$VMAC,10.10.10.10
dhcp-option=3,10.10.10.1
EOT
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-forward.conf
cp /media/sf_arp/lab/webapp.py /home/lab/webapp.py
cat > /etc/systemd/system/webapp.service <<'EOT'
[Unit]
Description=Lab login page
After=network.target
[Service]
ExecStart=/usr/bin/python3 /home/lab/webapp.py
Restart=always
[Install]
WantedBy=multi-user.target
EOT
systemctl disable NetworkManager 2>/dev/null || true
systemctl enable systemd-networkd dnsmasq webapp ssh
systemctl set-default multi-user.target
echo gateway ready