#!/bin/bash
set -e
hostnamectl set-hostname attacker
echo 'network: {config: disabled}' > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
rm -f /etc/netplan/*.yaml
cat > /etc/netplan/01-arp.yaml <<'EOT'
network:
  version: 2
  renderer: networkd
  ethernets:
    enp0s3:
      dhcp4: no
      addresses: [10.10.10.66/24]
EOT
chmod 600 /etc/netplan/01-arp.yaml
systemctl disable NetworkManager 2>/dev/null || true
systemctl enable systemd-networkd ssh
systemctl set-default multi-user.target
echo attacker ready