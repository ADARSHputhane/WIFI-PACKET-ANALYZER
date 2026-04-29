# Architecture

## Components

### 1. Flask Web App (`app/__init__.py`, `app/routes.py`)
Two HTTP endpoints:
- `POST /api/analyze` – accepts a PCAP, returns a JSON report.
- `POST /api/summarize` – accepts the report, returns an LLM-written
  natural-language briefing.

### 2. PCAP Parser (`app/utils/pcap_parser.py`)
Uses Scapy to walk every packet once and emit a compact summary dict
that downstream code can inspect cheaply.

Tracks:
- Per-protocol counts (802.11, IP, TCP, UDP, ARP)
- Source/destination IP and MAC frequency
- Destination port frequency (for scan detection)
- 802.11-specific counters: deauth, disassoc, beacon SSIDs per BSSID,
  probe requests
- ARP IP→MAC mapping (for spoof detection)
- Per-second packet rate (for the timeline)

### 3. Threat Detector (`app/utils/threat_detector.py`)
Pure-function rules that take the parsed summary and config thresholds,
and return a list of findings:

| Rule | Severity | Indicator |
|---|---|---|
| Deauth attack | critical | deauth_frames ≥ threshold |
| Disassoc flood | high | disassoc_frames ≥ threshold |
| ARP spoof | high | one IP claimed by multiple MACs |
| Port scan | medium | src IP touches many unique ports |
| Beacon flood | medium | one MAC advertises many SSIDs |
| Heavy probes | low | total probe-request volume high |
| Plaintext traffic | low | >30% packets on cleartext ports |

### 4. HF Summarizer (`app/models/hf_summarizer.py`)
- Builds a structured briefing string from findings + stats.
- Runs it through a `transformers.pipeline("summarization")` instance.
- Default model: `sshleifer/distilbart-cnn-12-6` (~250 MB, CPU-fast).
- Cached with `@lru_cache` so the model is loaded only once per process.

### 5. Frontend (`app/templates/index.html` + `app/static/`)
Vanilla HTML + CSS + JS — no build step.
- Drag-and-drop or click-to-select upload
- Severity-coloured threat cards with collapsible evidence
- Animated protocol-distribution bars
- Top-talkers tables
- Packets/sec timeline (CSS bar chart)
- Loader overlay during analysis

## Why heuristics first?

For a portfolio piece you want detections that:
1. Work on any small test PCAP without a labeled training set
2. Are explainable in an interview
3. Map cleanly to real attacker techniques

A trained ML model is in the roadmap (CICIDS2017 / Random Forest), and
the architecture is set up to drop one in alongside the heuristics.

## Data Flow

```
[Browser]
    │ multipart upload
    ▼
[Flask /api/analyze]
    │
    ▼
[scapy rdpcap] ──► parse_pcap() ──► detect_threats()
    │                                       │
    └──────────► JSON report ◄──────────────┘
                     │
                     ▼
              [Browser dashboard]
                     │
                     │ (user clicks "Generate")
                     ▼
              [/api/summarize]
                     │
                     ▼
              [HF summarization pipeline]
```
