# Simple intrusion detector: warns when one IP scans more than 10 ports.
import time 
from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict

seen_ports = defaultdict(set)  # for each IP, the different ports it has tried
alerted = set()  # remembers IPs already warned about
first_seen = {} # remembers when each IP was first seen


def show_packet(packet):
    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst
        if packet.haslayer(TCP):
            sport = packet[TCP].sport
            dport = packet[TCP].dport
        elif packet.haslayer(UDP):
            sport = packet[UDP].sport
            dport = packet[UDP].dport
        else:
            sport = None
            dport = None
        print(src, dst, sport, dport)
        if packet.haslayer(TCP) and packet[TCP].flags == "S":#only count syn packet 
            now = time.time()  # current time, in seconds
            # new IP, or its 10-second window is over: start counting again
            if src not in first_seen or now - first_seen[src] > 10:
                first_seen[src] = now
                seen_ports[src] = set()
            seen_ports[src].add(dport)
            # alert if one IP tried more than 10 ports and wasn't warned before
            if len(seen_ports[src]) > 10 and src not in alerted:
                print("ALERT", src)
                # file to write alerts to
                with open("alerts.txt", "a") as log:
                    log.write(f"Alert: {src} has connected to more than 10 unique ports.\n")
                alerted.add(src)  # remember this IP so it's only warned once
if __name__ == "__main__":
    sniff(prn=show_packet, count=0) #start listening ,send every packet to show_packet nd never stop untill i press ctrl+c