# sourced by the other scripts (runs on the MONITOR as user lab)
IF=enp0s3; GW=10.10.10.1; VIC=10.10.10.10; ATT=10.10.10.66
REPO=/media/sf_arp; CODE=$REPO/code; LAB=$REPO/lab; RAW=$HOME/raw
SSHO="-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o LogLevel=ERROR"
BASE=$HOME/baseline.json
rs() { local h=$1; shift; ssh $SSHO lab@$h "$@"; }          # run on another VM
mac_of() { rs $1 cat /sys/class/net/$IF/address; }
cfg() { python3 -c "import json,sys;print(json.load(open('$LAB/lab_config.json'))['$1'])"; }

loops_start() {   # $1 = flush | noflush
  rs $VIC "nohup bash $LAB/loop_victim.sh $1 >/dev/null 2>&1 &"
  [ "$1" = flush ] && rs $GW "nohup bash $LAB/loop_gateway.sh >/dev/null 2>&1 &"
  return 0
}
loops_stop() {
  rs $VIC "pkill -f '[l]oop_victim.sh'" 2>/dev/null
  rs $GW  "pkill -f '[l]oop_gateway.sh'" 2>/dev/null
  return 0
}
reset_state() {   # clean ARP caches (incl. static entries) on victim + gateway
  for h in $VIC $GW; do
    rs $h "sudo ip neigh del $GW dev $IF 2>/dev/null; sudo ip neigh del $VIC dev $IF 2>/dev/null; sudo ip neigh flush nud all dev $IF" 2>/dev/null
  done
  rs $ATT "sudo pkill -f '[a]rpspoof'; sudo pkill -f '[r]un_attack.sh'; sudo pkill -f '[l]owrate.py'; sudo pkill -f '[g]ratuitous.py'; sudo ip neigh flush nud all dev $IF" 2>/dev/null
  return 0
}
tools_start() {   # $1 = trial dir, $2 = seconds
  local D=$1 T=$2
  sudo ip link set $IF promisc on
  sudo sh -c ": > /tmp/arp.dat; chmod 666 /tmp/arp.dat"
  sudo tcpdump -U -n -i $IF -w $D/monitor.pcap arp >/dev/null 2>&1 &
  (sudo arpwatch -d -u root -i $IF -f /tmp/arp.dat 2>&1 | python3 -u $CODE/harness/tsline.py > $D/arpwatch.log) &
  (sudo stdbuf -oL snort -q -A console -c /etc/snort/arp.conf -i $IF 2>&1 | python3 -u $CODE/harness/tsline.py > $D/snort.log) &
  (cd $CODE && sudo env PYTHONPATH=$CODE python3 -m detector.detector live $IF --baseline $BASE \
      --out $D/scapy.jsonl --duration $T --stats-file $D/scapy_stats.json > $D/scapy.stdout 2>&1) &
  sleep 4   # let the tools attach
}
tools_stop() {
  sudo pkill -INT -f '[t]cpdump -U -n -i'
  sudo pkill -f '[a]rpwatch -d -u root'
  sudo pkill -f '[s]nort -q -A console'
  sudo pkill -INT -f '[d]etector.detector live'
  sleep 3
  sudo pkill -9 -f '[a]rpwatch -d -u root'; sudo pkill -9 -f '[s]nort -q -A console'
  return 0
}
wait_ssh() { sleep 20; for i in $(seq 1 $2); do rs $1 true 2>/dev/null && return 0; sleep 3; done; return 1; }
wait_host() { for i in $(seq 1 $2); do rs $1 true 2>/dev/null && return 0; sleep 3; done; return 1; }
hosts_up() { for h in $VIC $GW $ATT; do rs $h true 2>/dev/null || { echo "ABORT: $h is not reachable"; return 1; }; done; }
