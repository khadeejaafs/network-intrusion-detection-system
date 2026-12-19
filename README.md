# Hybrid Network Intrusion Detection System (IDS) in Python

A real-time network intrusion detection system I built step by step, to learn how network
attacks look and how to detect them. It combines **two detectors**: a simple rule and a
machine learning model. It also has a **REST API** and a live **web dashboard** that show the alerts.

## What is an IDS?

An Intrusion Detection System watches network traffic and raises an alert when something
looks like an attack, for example someone **scanning your ports** to find a way in.
This project watches the traffic of the machine it runs on.

## Why combine rules and ML (a "hybrid" IDS)?

| | Rule-based detection | ML-based detection |
|---|---|---|
| **How it works** | A fixed rule I wrote: "more than 10 ports in 10 seconds = port scan" | A Decision Tree that learned attack patterns from labelled data (NSL-KDD) |
| **Strengths** | Simple, fast, easy to explain, almost no false alarms | Can spot attacks the rule was never written for, and often **earlier** |
| **Weaknesses** | Only catches exactly what the rule describes | Can raise false alarms and is harder to explain |

Using **both together** gives the best of each. The rule is a reliable safety net, and the
ML model adds wider and faster detection. In my test the **ML model caught a port scan after
5 packets, and the rule after 11**.

## How it works

```
 network packet
      |
      v
 sniffer.py  --->  check 1: RULE  (SYN to > 10 ports in 10 s?)        ---> "port scan" alert
      |
      +------->  check 2: ML     (connection -> 6 clues -> Decision Tree) ---> "ML: attack" alert
                                                                              |
                                                          alerts.json  <------+
                                                              |
                                                api.py  (GET /alerts, JSON)
                                                              |
                                                dashboard.html  (refreshes every 3 s)
```

### The ML part, step by step

1. **Training** (`explore_data.py`): load NSL-KDD, keep only **6 features that a live sniffer
   can measure**, turn text into numbers with an `OrdinalEncoder`, train a small
   `DecisionTreeClassifier` (`max_depth=6`), and save the model and encoder with `joblib`.
2. **Packets -> connections** (`track_packet` in `sniffer.py`). NSL-KDD describes whole
   *connections*, not single packets, so the sniffer groups packets by
   (client, server, server port, protocol) and remembers whether the server answered or reset.
3. **Judge each connection 2 seconds later** (`judge_connections`), building the same clues
   NSL-KDD uses:
   - `protocol_type`: tcp / udp / icmp
   - `service`: from the server's port (80 / 443 -> http, 22 -> ssh, unknown -> private / other)
   - `flag`: knocked and never answered -> `S0`, door slammed (reset) -> `REJ`, otherwise `SF`
   - `count`, `srv_count`, `serror_rate`: from the connections of the **last 2 seconds**
     (same server, same service, and the share of failed knocks)
4. **Prediction**: the clues go into a one-row pandas table with the same column names as in
   training, the encoder turns words into the **same codes**, and the model answers 0 or 1.
5. **Threshold to cut false alarms**: an ML alert is raised only when **5 connections from the
   same IP within 10 seconds** look like attacks, and only once per IP.

### What went wrong first, and how I fixed it

My first version judged **every single packet** with 8 features. On my real network it raised
**59 false alarms in about 5 minutes** of normal browsing (Google, GitHub, even my own laptop).
I tested the model to find out why:

- **HTTPS looked like an attack.** In NSL-KDD (1999 traffic), *every* `http_443` row is an
  attack, but today almost all web traffic is HTTPS. Fix: treat port 443 as normal `http`.
- **Packets vs connections.** In NSL-KDD, `S0` means "knocked and *never* got an answer", but
  a single SYN packet can't know that yet, so every normal connection looked like a failed one.
  Fix: judge whole connections, 2 seconds after they start.
- **Overfitting.** The unlimited tree memorised exact byte sizes (e.g. "1500 bytes = attack").
  Fix: drop `src_bytes` / `dst_bytes` and limit the tree to `max_depth=6`.

The new model scores a little lower on the dataset, but works far better on live traffic.

## Project files

| File | What it is |
|---|---|
| `sniffer.py` | The live hybrid detector: packet capture, the port-scan rule and the ML check |
| `test_sniffer.py` | A test that feeds fake port-scan packets to the detector |
| `real_scan_test.py` | A real test: my laptop scans ports 1-100 of my own router |
| `explore_data.py` | Loads NSL-KDD, prepares the data, trains and saves the ML model |
| `ids_model.pkl` | The trained Decision Tree model |
| `encoder.pkl` | Converts text features (like `tcp`, `http`) into the numbers the model uses |
| `api.py` | Flask REST API: `GET /alerts` returns all alerts as JSON, `/` shows the dashboard |
| `templates/dashboard.html` | Web dashboard: a table of alerts that updates every 3 seconds |
| `notes/` | My study notes (REST API) |

## How to run

**Requirements:** Python 3, and on Windows [Npcap](https://npcap.com) (needed for packet capture).

```
python -m pip install scapy pandas scikit-learn joblib flask
```

**1. Run the live detector** (run the terminal as administrator; stop with Ctrl + C):

```
python sniffer.py
```

**2. Run the API and dashboard** (in a second terminal), then open http://127.0.0.1:5000

```
python api.py
```

**Run the test** (no network needed):

```
python test_sniffer.py
```

**Real-network test** (while `sniffer.py` runs; only scan devices you own):

```
python real_scan_test.py
```

**Train the ML model:** download `KDDTrain+.txt` from the NSL-KDD dataset, put it in a
`data/` folder, then run:

```
python explore_data.py
```

## Results

- **Port-scan test** (15 fake SYN packets from one IP to 15 different ports): the rule alerts
  after the 11th port, and the ML alerts once it judges the unanswered connections (2 seconds
  later). Each fires only once, and both are saved to `alerts.json` for the API and dashboard.
- **Normal browsing, rule:** a few minutes of YouTube and Reddit gave **no false alerts**.
- **Normal browsing, first ML version (per packet):** **59 false alarms in ~5 minutes**, which
  led to the redesign above.
- **Normal browsing, new ML version (per connection):** **0 false alarms** on my real Wi-Fi
  (YouTube, Google), and also 0 in a 10-minute simulation of busy browsing (HTTPS, QUIC, DNS,
  broadcasts).
- **Real port scan on my Wi-Fi** (`real_scan_test.py`: my laptop knocks on ports 1-100 of my own
  router): **both detectors caught it**, the rule first and the ML about 1 second later, and both
  alerts showed up on the dashboard.

  | Real-network test | First ML version | Now |
  |---|---|---|
  | Normal browsing | 59 false alarms | **0** |
  | Real port scan | - | **rule + ML both alert** |
- **ML model accuracy:**

  | Model | 20% hold-out (same data) | KDDTest+ (harder, new attack types) |
  |---|---|---|
  | First: 8 features, no depth limit | 99.7% | 82% |
  | Now: 6 features, `max_depth=6`, HTTPS as http | 97.0% | 73% |

## Limitations (honest notes)

- **Simplified connections**: client and server are guessed from the ports, and the flags are
  a simplified version of NSL-KDD's (only `S0`, `REJ`, `SF`).
- **Lower dataset accuracy**: I chose fewer false alarms over a higher score on the 1999
  dataset (73% on KDDTest+). The ML is a second opinion next to the rule, not a replacement.
- **Short live tests so far**: the real-network tests were a few minutes long; a longer run
  (hours, more devices) would give a better false-alarm rate.
- **NSL-KDD is old**: it is based on 1999 traffic, so it does not fully match modern networks.
- **Protects one machine**: it only sees the traffic of the computer it runs on.
- **IPv4 only**: IPv6 traffic is not checked yet.

## Next steps

- [x] Connect the ML model to the live sniffer
- [x] REST API (Flask) to view alerts
- [x] Web dashboard
- [x] Test the ML on real traffic, find the false alarms, and redesign it
- [x] Evaluate on the harder `KDDTest+.txt` file
- [ ] Longer real-network run (hours, more devices)
- [ ] Retrain the model with my own labelled traffic (normal browsing + real scans)
- [ ] More detectors: SYN flood, brute force
- [ ] Watch a whole network (router mirror port or a Raspberry Pi) instead of one laptop
- [ ] IPv6 support

## What I learned

Packet structure (IP, TCP, UDP, ports), the TCP three-way handshake, how port scans work,
writing detection rules, testing with crafted packets, and the full ML workflow: loading data,
choosing features, encoding text, train/test split, training and saving a model.
Then **using a trained model on live data** (rebuilding the same features, using the same
encoder), why a **threshold** helps against false alarms, how **dataset bias** and
**overfitting** show up only when you test on real traffic, and building a **REST API** with Flask
and a **dashboard** that fetches JSON with JavaScript.
