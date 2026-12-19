# HYBRID intrusion detector: two checks work together on live traffic
#   1. RULE  - warns when one IP knocks (SYN) on more than 10 ports in 10 seconds (port scan)
#   2. ML    - a Decision Tree trained on NSL-KDD judges every CONNECTION (not single packets)
#              2 seconds after it starts, and warns when 5 connections from the same IP
#              within 10 seconds look like an "attack"
# Both checks save their alerts to alerts.json, so the API and dashboard can show them.
import json                       #pound import json to read and write alerts.json
import joblib                    # import joblib to load the trained model and encoder
import time
from datetime import datetime     # to stamp each alert with the time
from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
import pandas as pd               # to put the clues in a table, like in training


# ---------- RULE memory (port-scan check) ----------
seen_ports = defaultdict(set)  # for each IP, the different ports it has tried

# ========== ML INTEGRATION: load the model trained in explore_data.py ==========
model = joblib.load("ids_model.pkl") # load the trained model from file
encoder = joblib.load("encoder.pkl") # load the word->number codes too
features = ["protocol_type", "service", "flag",
            "count", "srv_count", "serror_rate"]   # same 6 names as in explore_data.py
text_columns = ["protocol_type", "service", "flag"]  # the 3 columns with words

# Port number -> service name (the names the model learned in NSL-KDD)
services = {
    80: "http",
    443: "http",      # HTTPS = normal web traffic today (NSL-KDD's "http_443" is from 1999 and all attacks)
    21: "ftp",
    20: "ftp_data",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain_u",
    110: "pop_3",
}

# ---------- RULE memory (port-scan check) ----------
alerted = set()  # remembers IPs already warned about
first_seen = {} # remembers when each IP was first seen

# ---------- ML memory ----------
connections = {}               # open connections, waiting 2 seconds before the model judges them
finished = []                  # connections judged in the last 2 seconds, used for count / srv_count / serror_rate
ml_hits = defaultdict(list)    # for each IP, the times when the model called one of its connections an "attack"
ml_alerted = set()             # IPs already warned about by the ML


# Save one alert to alerts.json so the API can read it later
def save_alert(attack_type, src_ip):
    # Pack the alert details into a labelled dictionary
    alert = {
        "time": datetime.now().isoformat(),  # when the attack was seen
        "src_ip": src_ip,                    # the attacker's IP address
        "type": attack_type                  # e.g. "port scan" or "ML anomaly"
    }
    # Open the file in append mode ("a"), so old alerts are kept
    with open("alerts.json", "a") as f:
        # Turn the dictionary into JSON text and write it as one line
        f.write(json.dumps(alert) + "\n")


# ========== ML INTEGRATION, step A: group packets into connections ==========
# NSL-KDD describes whole CONNECTIONS, not single packets. Judging single packets gave
# lots of false alarms, so we collect the packets of each connection and judge it later.
def track_packet(packet, now):
    src = packet[IP].src
    dst = packet[IP].dst

    # 1. protocol and ports
    if packet.haslayer(TCP):
        protocol = "tcp"
        sport, dport = packet[TCP].sport, packet[TCP].dport
    elif packet.haslayer(UDP):
        protocol = "udp"
        sport, dport = packet[UDP].sport, packet[UDP].dport
    else:
        protocol = "icmp"   # e.g. ping
        sport, dport = 0, 0  # icmp has no ports

    # 2. who is the client and who is the server?
    # A SYN-only packet always comes from the client (its first knock).
    # Otherwise: the server uses the small, well-known port (443), the client a big random one (54321).
    is_syn = protocol == "tcp" and packet[TCP].flags == "S"
    if is_syn or dport <= sport:
        client, server, server_port = src, dst, dport     # this packet goes client -> server
        from_client = True
    else:
        client, server, server_port = dst, src, sport     # this packet goes server -> client
        from_client = False

    # 3. one entry per connection: (client, server, server port, protocol)
    key = (client, server, server_port, protocol)
    if key not in connections:
        if protocol == "tcp":
            service = services.get(server_port, "private")   # unknown TCP port -> "private"
        else:
            service = services.get(server_port, "other")     # unknown UDP port -> "other"
        connections[key] = {"start": now, "service": service,
                            "syn": False, "answered": False, "reset": False}
    conn = connections[key]

    # 4. remember what happened, so we can work out the flag later
    if protocol == "tcp":
        flags = packet[TCP].flags
        if from_client and "S" in flags:
            conn["syn"] = True               # the client knocked
        if not from_client:
            if "R" in flags:
                conn["reset"] = True         # the server slammed the door
            else:
                conn["answered"] = True      # the server answered


# ========== ML INTEGRATION, step B: judge connections that are 2 seconds old ==========
def judge_connections(now):
    for key in list(connections):            # list() because we delete while looping
        conn = connections[key]
        if now - conn["start"] < 2:
            continue                         # too young: give the server time to answer
        del connections[key]                 # judged once, then forgotten
        client, server, server_port, protocol = key

        # 1. flag: how did the connection go? (the same codes NSL-KDD uses)
        if conn["reset"] and not conn["answered"]:
            flag = "REJ"                     # knocked, and the door was slammed (closed port)
        elif conn["syn"] and not conn["answered"]:
            flag = "S0"                      # knocked, and nobody ever answered
        else:
            flag = "SF"                      # a normal connection

        # 2. count / srv_count / serror_rate over the connections of the last 2 seconds
        finished.append((now, server, conn["service"], flag))
        finished[:] = [f for f in finished if now - f[0] <= 2]           # forget older ones
        same_host = [f for f in finished if f[1] == server]               # to the same server
        count = len(same_host)
        srv_count = len([f for f in finished if f[2] == conn["service"]])  # to the same service
        serror_rate = sum(1 for f in same_host if f[3] == "S0") / count   # fraction of failed knocks

        # 3. ask the model
        row = pd.DataFrame([[protocol, conn["service"], flag, count, srv_count, serror_rate]],
                           columns=features)                         # 1-row table with the 6 clues
        row[text_columns] = encoder.transform(row[text_columns])     # words -> numbers, like in training
        if model.predict(row)[0] == 1:                               # the model says 1 = attack
            hits = ml_hits[client]
            hits.append(now)                                         # one more "attack" connection
            hits[:] = [t for t in hits if now - t <= 10]             # keep only the last 10 seconds
            if len(hits) >= 5 and client not in ml_alerted:          # 5 in 10 seconds -> now we trust it
                print("ML ALERT", client)
                save_alert("ML: attack", client)                     # save it, so the dashboard shows it
                ml_alerted.add(client)                               # warn only once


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

        # ========== ML INTEGRATION: check 2 (ML model) ==========
        now = time.time()               # current time, in seconds
        track_packet(packet, now)       # add this packet to its connection
        judge_connections(now)          # judge the connections that are 2 seconds old

        # ---------- check 1: RULE (port scan) ----------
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
                save_alert("port scan", src)  # save the alert to alerts.json for the API

                alerted.add(src)  # remember this IP so it's only warned once
if __name__ == "__main__":
    sniff(prn=show_packet, count=0) #start listening ,send every packet to show_packet nd never stop untill i press ctrl+c
