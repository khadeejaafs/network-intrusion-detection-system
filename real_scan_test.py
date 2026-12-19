# REAL port-scan test: my laptop knocks on the first 100 ports of my OWN Wi-Fi router.
# Unlike test_sniffer.py, these are real packets on the real network.
# 1. In terminal 1 (as administrator):  python sniffer.py
# 2. In terminal 2:                     python real_scan_test.py
# The sniffer should raise ALERT (rule) and ML ALERT for my laptop's IP (192.168.1.21),
# because this time my laptop is the "attacker".
# Only scan devices you own!
import socket

router = "192.168.1.1"   # my own Wi-Fi router

for port in range(1, 101):
    s = socket.socket()                     # a new TCP connection
    s.settimeout(0.2)                       # don't wait long for an answer
    result = s.connect_ex((router, port))   # knock on the port: 0 = open, anything else = closed
    if result == 0:
        print("open port:", port)
    s.close()

print("scan finished")
