#!/bin/bash
networkctl renew enp0s3
sleep 5
ip -br addr show enp0s3
ping -c 2 10.10.10.1
curl -s http://10.10.10.1/ | head -c 80; echo
ip neigh flush all; ping -c 2 10.10.10.1