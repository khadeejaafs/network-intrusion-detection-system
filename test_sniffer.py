# This file tests my intrusion detection system by building fake port scan packets
# and checking that the alert fires.
from scapy.all import IP, TCP  # tools to build fake packets
import sniffer  # borrow show_packet from my sniffer
import time     # to wait 2 seconds at the end

# Fake port scan: a pretend attacker knocks on ports 1 to 15 very fast.
# Each fake packet goes straight to show_packet, nothing is sent on the
# real network. The rule should raise an alert after the 11th port,
# and the ML an alert once it has judged the connections.
attacker = "10.0.0.99"  # a pretend attacker's IP

for port in range(1, 16):
    fake = IP(src=attacker, dst="192.168.1.21") / TCP(sport=40000, dport=port, flags="S")
    sniffer.show_packet(fake)

# The ML judges each connection 2 seconds after it starts (to see if anyone answered).
# Nobody answers our fake knocks, so wait 2 seconds and let the ML judge them.
time.sleep(2.1)
sniffer.judge_connections(time.time())
