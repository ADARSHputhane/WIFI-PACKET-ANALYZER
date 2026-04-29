"""Configuration for the WiFi Packet Analyzer."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-change-me-in-production")
    UPLOAD_FOLDER = BASE_DIR / "data" / "uploads"
    MAX_CONTENT_LENGTH = 100 * 1024 * 1024  # 100 MB
    ALLOWED_EXTENSIONS = {"pcap", "pcapng", "cap"}

    # Hugging Face model used for natural-language threat summaries.
    # Small, fast, freely downloadable on first run.
    HF_SUMMARY_MODEL = os.environ.get(
        "HF_SUMMARY_MODEL", "sshleifer/distilbart-cnn-12-6"
    )

    # Toggle for live capture (requires admin/root + monitor mode)
    ENABLE_LIVE_CAPTURE = os.environ.get("ENABLE_LIVE_CAPTURE", "false").lower() == "true"

    # Heuristic thresholds for anomaly detection
    DEAUTH_THRESHOLD = 20            # deauth frames per window = possible deauth attack
    ARP_SPOOF_THRESHOLD = 5          # duplicate IP→MAC mappings = possible ARP spoof
    PORT_SCAN_THRESHOLD = 50         # unique ports from one src in a window = scan
    BEACON_FLOOD_THRESHOLD = 100     # SSIDs from one MAC = beacon flood
    WINDOW_SECONDS = 60
