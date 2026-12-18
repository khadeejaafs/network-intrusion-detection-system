# This file tests my intrusion detection system by building fake port scan packets
# and checking that the alert fires.
from scapy.all import IP, TCP  # tools to build fake packets
import sniffer  # borrow show_packet from my sniffer

# Fake port scan: a pretend attacker knocks on ports 1 to 15 very fast.
# Each fake packet goes straight to show_packet, nothing is sent on the
# real network. The detector should raise an alert after the 11th port.
attacker = "10.0.0.99"  # a pretend attacker's IP

for port in range(1, 16):
    fake = IP(src=attacker, dst="192.168.1.21") / TCP(sport=40000, dport=port, flags="S")
    sniffer.show_packet(fake)
