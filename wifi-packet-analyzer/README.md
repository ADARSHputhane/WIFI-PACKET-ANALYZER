# PCAP.SCAN — WiFi Packet Analyzer

A Flask-based web application that performs deep inspection of `.pcap` /
`.pcapng` files, detects common Wi-Fi and network attacks using rule-based
heuristics, and produces a natural-language analyst briefing using a small
open-source Hugging Face transformer.

Built as a portfolio cybersecurity project (SOC / Blue-Team / AI-Sec).

---

## Features

- **PCAP upload & deep parse** with [Scapy](https://scapy.net/)
- **Threat detection** (heuristic rules):
  - 802.11 deauthentication / disassociation flood
  - ARP spoofing (same IP claimed by multiple MACs)
  - Port scans (one source touching many ports)
  - Beacon-flood / fake-AP activity
  - Excessive probe-request leakage
  - Plaintext-traffic prevalence
- **AI summary** powered by a Hugging Face summarization model
  (`sshleifer/distilbart-cnn-12-6` by default — small & free)
- **Modern dark UI** with protocol bars, top-talker tables, packets/sec
  timeline and severity-colored threat cards
- **Anaconda environment** for one-command setup

---

## Project Structure

```
wifi-packet-analyzer/
├── app/
│   ├── __init__.py            # Flask app factory
│   ├── routes.py              # /api/analyze, /api/summarize endpoints
│   ├── models/
│   │   └── hf_summarizer.py   # Hugging Face summarization pipeline
│   ├── utils/
│   │   ├── pcap_parser.py     # Scapy PCAP parser
│   │   └── threat_detector.py # Heuristic threat rules
│   ├── templates/
│   │   └── index.html         # Main UI
│   └── static/
│       ├── css/style.css      # Cyber-terminal dark theme
│       └── js/app.js          # Frontend logic
├── data/
│   ├── sample_pcaps/          # Drop test pcaps here
│   └── uploads/               # Runtime upload buffer
├── tests/
│   └── test_threat_detector.py
├── docs/
│   └── ARCHITECTURE.md
├── config.py                  # All thresholds + Flask config
├── environment.yml            # Conda environment
├── requirements.txt           # Pip alternative
├── run.py                     # Entry point
└── README.md
```

---

## Setup (Anaconda + PowerShell on Windows)

> Tested on Windows 11 with Anaconda Distribution and PowerShell 7.

### 1. Clone / unzip the project

```powershell
cd $HOME\Documents
# git clone <your-repo>  OR unzip the provided folder
cd wifi-packet-analyzer
```

### 2. Create the Conda environment

```powershell
conda env create -f environment.yml
```

This creates an environment named **`wifi-analyzer`** with Python 3.10
and all required packages. Total install time ≈ 5–10 min depending on
network (PyTorch is ~1 GB).

### 3. Activate it

```powershell
conda activate wifi-analyzer
```

If PowerShell complains about activation, run once:

```powershell
conda init powershell
# then close & reopen PowerShell
```

### 4. (Optional) Verify Scapy install

```powershell
python -c "from scapy.all import rdpcap; print('Scapy OK')"
```

### 5. Run the app

```powershell
python run.py
```

Open <http://127.0.0.1:5000> in your browser.

---

## Usage

1. Drag-and-drop a `.pcap`, `.pcapng`, or `.cap` file onto the upload
   card (or click **SELECT FILE**).
2. Click **EXECUTE ANALYSIS**.
3. Review the dashboard:
   - Capture overview stats
   - Detected threats (severity-coloured)
   - Protocol distribution bars
   - Top talkers
   - Packets-per-second timeline
4. Click **GENERATE** in the AI Analyst Briefing block to produce a
   natural-language summary. *First click downloads the HF model
   (~250 MB) — subsequent calls are instant.*

### Where to get test PCAPs

- **Wireshark sample captures** —
  <https://wiki.wireshark.org/SampleCaptures>
- **Malware-Traffic-Analysis.net** (great for SOC training) —
  <https://www.malware-traffic-analysis.net/>
- **NETRESEC PCAP files** — <https://www.netresec.com/?page=PcapFiles>

Drop them into `data/sample_pcaps/` for convenience.

---

## How It Works

```
                    +-------------------+
PCAP upload  ─────► |  scapy rdpcap()   |
                    +---------+---------+
                              │
                              ▼
                    +-------------------+
                    | pcap_parser.py    |  ← per-packet feature extraction
                    +---------+---------+
                              │ summary dict
                              ▼
                    +-------------------+
                    | threat_detector.py|  ← heuristic rules
                    +---------+---------+
                              │ findings list
                              ▼
                  +---------------------+
                  |     /api/analyze    |  ← Flask returns JSON
                  +----------+----------+
                             │
                             ▼
                       Browser dashboard
                             │
                             ▼ (on demand)
                  +---------------------+
                  |  /api/summarize     |
                  |  hf_summarizer.py   |  ← distilbart from HuggingFace
                  +---------------------+
```

---

## Configuration

Edit `config.py` to tune detection thresholds:

| Setting | Default | Meaning |
|---|---|---|
| `DEAUTH_THRESHOLD` | 20 | deauth frames flagged as attack |
| `ARP_SPOOF_THRESHOLD` | 5 | duplicate IP↔MAC pairs flagged |
| `PORT_SCAN_THRESHOLD` | 50 | unique ports per src ⇒ scan |
| `BEACON_FLOOD_THRESHOLD` | 100 | unique SSIDs per MAC ⇒ flood |
| `MAX_CONTENT_LENGTH` | 100 MB | max upload size |
| `HF_SUMMARY_MODEL` | distilbart-cnn-12-6 | swap any HF summarization model |

Override via environment variables, e.g.:

```powershell
$env:HF_SUMMARY_MODEL = "facebook/bart-large-cnn"
python run.py
```

---

## Run the tests

```powershell
conda activate wifi-analyzer
pip install pytest
pytest tests/ -v
```

---

## Roadmap / Resume Talking Points

- Replace heuristics with a trained ML classifier (e.g., Random Forest
  on CICIDS2017 features)
- Add live capture mode using `scapy.sniff()` with monitor-mode adapter
- Persist scan history with SQLite
- Add Docker Compose for one-command deploy
- Authentication + multi-user dashboard
- Integrate MITRE ATT&CK technique mapping for each finding

---

## Troubleshooting

| Issue | Fix |
|---|---|
| `conda env create` is slow | Use `mamba env create -f environment.yml` for ~5× faster solves |
| Scapy import error on Windows | Install [Npcap](https://npcap.com/) (only needed for live capture) |
| HF model download blocked | `$env:HF_HUB_OFFLINE=1` after the first successful download |
| Port 5000 already in use | Edit `run.py` → `port=5050` |
| `ModuleNotFoundError: torch` | `pip install torch --index-url https://download.pytorch.org/whl/cpu` |

---

## License

MIT — use it, fork it, put it on your résumé.
