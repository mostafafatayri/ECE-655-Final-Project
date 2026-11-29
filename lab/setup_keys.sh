#!/bin/bash
# run on the MONITOR as lab (no sudo)
[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
for h in 10.10.10.10 10.10.10.1 10.10.10.66; do
  sshpass -p lab ssh-copy-id -o StrictHostKeyChecking=no lab@$h
done
for h in 10.10.10.10 10.10.10.1 10.10.10.66; do
  ssh -o BatchMode=yes -o StrictHostKeyChecking=no lab@$h hostname
done