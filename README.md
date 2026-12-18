# Network Intrusion Detection System (IDS) in Python

A real-time network intrusion detection system I am building step by step, to learn how
network attacks look and how to detect them, first with rules and then with machine learning.

## What it does

- **Live packet sniffing**: captures packets on my network with Scapy and shows the source IP,
  destination IP and ports.
- **Port-scan detection (rule-based)**: if one IP sends connection requests (TCP SYN packets)
  to **more than 10 different ports within 10 seconds**, it raises an alert.
  - Each attacker is alerted **only once** (no alert spam).
  - Alerts are saved to `alerts.txt`.
  - Only SYN packets are counted, so normal website replies don't cause false alarms.
- **Machine learning model**: a Decision Tree trained on the NSL-KDD dataset to classify
  network connections as **normal** or **attack**.

## Project files

| File | What it is |
|---|---|
| `sniffer.py` | The live sniffer and port-scan detector |
| `test_sniffer.py` | A test that feeds fake port-scan packets to the detector |
| `explore_data.py` | Loads NSL-KDD, prepares the data, trains and saves the ML model |
| `ids_model.pkl` | The trained Decision Tree model |
| `encoder.pkl` | Converts text features (like `tcp`, `http`) into the numbers the model uses |

## How to run

**Requirements:** Python 3, and on Windows [Npcap](https://npcap.com) (needed for packet capture).

```
python -m pip install scapy pandas scikit-learn joblib
```

**Run the live detector** (run the terminal as administrator; stop with Ctrl + C):

```
python sniffer.py
```

**Run the test** (no network needed):

```
python test_sniffer.py
```

**Train the ML model:** download `KDDTrain+.txt` from the NSL-KDD dataset, put it in a
`data/` folder, then run:

```
python explore_data.py
```

## Results

- **Port-scan test:** 15 fake SYN packets from one IP to 15 different ports. The alert fired
  right after the 11th port, only once, and was saved to `alerts.txt`.
- **Normal browsing test:** a few minutes of YouTube and Reddit gave **no false alerts**.
- **ML model:** **99.7% accuracy** on a 20% hold-out set of NSL-KDD training data, using 8 features
  the sniffer can measure: `protocol_type`, `service`, `flag`, `src_bytes`, `dst_bytes`,
  `count`, `srv_count`, `serror_rate`.

## Limitations (honest notes)

- **IPv4 only**: IPv6 traffic is not checked yet.
- **The 99.7% is optimistic**: the test rows come from the same dataset as the training rows.
  NSL-KDD's separate test file (`KDDTest+.txt`) contains new attack types and is harder.
- **NSL-KDD is old**: it is based on 1999 traffic, so it does not fully match modern networks.
- **The ML model is not connected to the live sniffer yet**: that is the next step.

## Next steps

- [ ] Connect the ML model to the live sniffer
- [ ] Evaluate on the harder `KDDTest+.txt` file
- [ ] REST API (Flask) to view alerts
- [ ] Web dashboard
- [ ] More detectors: SYN flood, brute force
- [ ] IPv6 support

## What I learned

Packet structure (IP, TCP, UDP, ports), the TCP three-way handshake, how port scans work,
writing detection rules, testing with crafted packets, and the full ML workflow: loading data,
choosing features, encoding text, train/test split, training and saving a model.
