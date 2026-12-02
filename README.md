# Network Packet Analyzer

A real-time network packet analysis tool with a minimal web dashboard. Built with Python, Scapy, and Flask.

---

## Features

- **Live Capture** — Sniff real network traffic across any interface
- **Deep Packet Inspection** — Decode TCP, UDP, DNS, ICMP, IPv4/IPv6 headers, flags, TTL, and payload
- **Anomaly Detection** — Automatic alerts for SYN port scans and high-rate packet floods
- **Minimal Web UI** — Real-time packet stream, protocol charts, traffic timeline, and top talkers
- **CSV Export** — One-click export of all captured packets
- **Lab Simulator** — Inject test traffic without needing admin rights

---

## Stack

| Layer | Technology |
|-------|-----------|
| Capture | Scapy 2.8 |
| Backend | Python 3 · Flask |
| Frontend | HTML · Vanilla CSS · Vanilla JS · Chart.js |

---

## Project Structure

```
Network-Packet-Analyzer/
├── web_server.py        # Flask app & REST API
├── run_ui.py            # One-click launcher (server + browser)
├── capture.py           # CLI capture script
├── packet_parser.py     # Packet decoder (IP, TCP, UDP, DNS, ICMP)
├── anomaly_detector.py  # Threat heuristics engine
├── packet_statistics.py # Traffic aggregator
├── packet_exporter.py   # CSV export
├── interfaces.py        # List available interfaces
├── templates/
│   └── index.html       # Web UI
├── static/
│   ├── css/style.css    # Minimal dark stylesheet
│   └── js/app.js        # Live polling & chart logic
└── requirements.txt
```

---

## Quick Start

**1. Clone**
```bash
git clone https://github.com/Araf1011/Network-Packet-Analyzer.git
cd Network-Packet-Analyzer
```

**2. Create virtual environment**
```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# Linux / macOS
source .venv/bin/activate
```

**3. Install dependencies**
```bash
pip install -r requirements.txt
```

**4. Launch the web dashboard**
```bash
python run_ui.py
```

Opens at → **http://127.0.0.1:5000**

> **Windows:** Run the terminal as **Administrator** for live packet capture.  
> **Linux/macOS:** Run with `sudo`.  
> **Npcap** is required on Windows — [download here](https://npcap.com/).

---

## Web Dashboard

| Section | Description |
|---------|-------------|
| Start / Stop | Begin or end live packet capture on any interface |
| Protocol Filters | Instantly filter stream by TCP, UDP, DNS, HTTPS, ICMP |
| BPF Filter | Enter a raw BPF expression (e.g. `port 80`) |
| Charts | Live protocol donut, packets/sec timeline, top source IPs |
| Packet Table | Scrolling real-time stream with per-row inspection |
| Packet Inspector | Click any row to view headers, flags, hex + ASCII payload |
| Export CSV | Download all captured packets as a timestamped CSV |
| Simulator | Inject mixed, port scan, or SYN flood test packets |

---

## CLI Usage

List available network interfaces:
```bash
python interfaces.py
```

Run the interactive CLI capture:
```bash
python capture.py
```

Run anomaly detection unit tests:
```bash
python test_anomaly.py
```

---

## Anomaly Detection

| Rule | Trigger | Window |
|------|---------|--------|
| High Packet Rate | ≥ 50 packets from one source | 10 seconds |
| TCP Port Scan | ≥ 15 unique SYN destinations from one source | 30 seconds |

Alerts include a 30-second cooldown per source IP to prevent alert fatigue.

---

## Requirements

```
scapy>=2.8.0
flask>=3.0.0
```
