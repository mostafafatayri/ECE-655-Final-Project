#!/bin/bash
set -e
GW=$1; VIC=$2
hostnamectl set-hostname monitor
echo 'network: {config: disabled}' > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
rm -f /etc/netplan/*.yaml
cat > /etc/netplan/01-arp.yaml <<'EOT'
network:
  version: 2
  renderer: networkd
  ethernets:
    enp0s3:
      dhcp4: no
      addresses: [10.10.10.99/24]
EOT
chmod 600 /etc/netplan/01-arp.yaml
cat > /etc/systemd/system/promisc.service <<'EOT'
[Unit]
Description=Promiscuous mode on enp0s3
After=network.target
[Service]
Type=oneshot
ExecStart=/sbin/ip link set enp0s3 promisc on
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOT
systemctl enable promisc ssh
mkdir -p /home/lab/data /home/lab/baselines; chown -R lab:lab /home/lab
cat > /etc/snort/arp.rules <<'EOT'
alert ( msg:"ARPSPOOF_UNICAST_ARP_REQUEST"; sid:1; gid:112; rev:1; metadata:rule-type preproc; )
alert ( msg:"ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC"; sid:2; gid:112; rev:1; metadata:rule-type preproc; )
alert ( msg:"ARPSPOOF_ETHERFRAME_ARP_MISMATCH_DST"; sid:3; gid:112; rev:1; metadata:rule-type preproc; )
alert ( msg:"ARPSPOOF_ARP_CACHE_OVERWRITE_ATTACK"; sid:4; gid:112; rev:1; metadata:rule-type preproc; )
EOT
cat > /etc/snort/arp.conf <<EOT
preprocessor arpspoof
preprocessor arpspoof_detect_host: 10.10.10.1 $GW
preprocessor arpspoof_detect_host: 10.10.10.10 $VIC
include /etc/snort/arp.rules
EOT
echo monitor ready