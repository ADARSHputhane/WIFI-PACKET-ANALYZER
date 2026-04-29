"""HTTP routes for the WiFi Packet Analyzer."""
from __future__ import annotations

import uuid
from pathlib import Path

from flask import Blueprint, current_app, jsonify, render_template, request
from werkzeug.utils import secure_filename

from app.utils.pcap_parser import parse_pcap
from app.utils.threat_detector import detect_threats
from app.models.hf_summarizer import summarize_findings
import app.utils.live_capture as lc

bp = Blueprint("main", __name__)


def allowed_file(filename: str) -> bool:
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in current_app.config["ALLOWED_EXTENSIONS"]
    )


@bp.route("/")
def index():
    return render_template("index.html")


@bp.route("/api/health")
def health():
    return jsonify({"status": "ok"})


@bp.route("/api/analyze", methods=["POST"])
def analyze():
    """Receive a PCAP, parse it, detect threats, return JSON report."""
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400
    if not allowed_file(file.filename):
        return jsonify({"error": "Unsupported file type. Use .pcap, .pcapng, or .cap"}), 400

    # Save with a unique name
    filename = secure_filename(file.filename)
    unique_name = f"{uuid.uuid4().hex}_{filename}"
    save_path: Path = current_app.config["UPLOAD_FOLDER"] / unique_name
    file.save(save_path)

    try:
        packets_summary = parse_pcap(str(save_path))
        threats = detect_threats(packets_summary, current_app.config)

        report = {
            "filename": filename,
            "stats": packets_summary["stats"],
            "protocols": packets_summary["protocol_counts"],
            "top_talkers": packets_summary["top_talkers"],
            "wifi_summary": packets_summary["wifi_summary"],
            "threats": threats,
            "timeline": packets_summary["timeline"],
        }
        return jsonify(report)
    except Exception as e:
        current_app.logger.exception("Failed to analyze PCAP")
        return jsonify({"error": f"Analysis failed: {str(e)}"}), 500
    finally:
        # Cleanup uploaded file
        try:
            save_path.unlink(missing_ok=True)
        except Exception:
            pass


@bp.route("/api/summarize", methods=["POST"])
def summarize():
    """Use a Hugging Face model to write a natural-language threat summary."""
    data = request.get_json(silent=True) or {}
    threats = data.get("threats", [])
    stats = data.get("stats", {})

    if not threats and not stats:
        return jsonify({"summary": "No data provided to summarize."})

    try:
        summary = summarize_findings(threats, stats)
        return jsonify({"summary": summary})
    except Exception as e:
        current_app.logger.exception("Summarization failed")
        return jsonify({"error": f"Summarization failed: {str(e)}"}), 500


# ── Live capture ─────────────────────────────────────────────────────────────

@bp.route("/api/interfaces")
def get_interfaces():
    """Return available network interfaces for live capture."""
    interfaces = lc.get_interfaces()
    return jsonify({
        "interfaces": interfaces,
        "npcap_hint": len(interfaces) == 0,
    })


@bp.route("/api/live-capture/start", methods=["POST"])
def live_capture_start():
    """Start capturing on the specified interface."""
    data = request.get_json(silent=True) or {}
    iface = data.get("iface", "").strip()
    if not iface:
        return jsonify({"error": "iface required"}), 400
    try:
        lc.start_capture(iface)
        return jsonify({"status": "capturing", "iface": iface})
    except Exception as e:
        current_app.logger.exception("Failed to start live capture")
        return jsonify({"error": f"Capture failed: {str(e)}"}), 500


@bp.route("/api/live-capture/poll")
def live_capture_poll():
    """Return a live snapshot of current capture stats."""
    state = lc.get_current_state()
    if state is None:
        return jsonify({"error": "No capture running"}), 404
    return jsonify(state.snapshot())


@bp.route("/api/live-capture/stop", methods=["POST"])
def live_capture_stop():
    """Stop the running capture and return a full threat-analysis report."""
    state = lc.stop_capture()
    if state is None:
        return jsonify({"error": "No capture was running"}), 404

    packets_summary = state.to_pcap_summary()
    threats = detect_threats(packets_summary, current_app.config)

    report = {
        "filename": "live-capture",
        "stats": packets_summary["stats"],
        "protocols": packets_summary["protocol_counts"],
        "top_talkers": packets_summary["top_talkers"],
        "wifi_summary": packets_summary["wifi_summary"],
        "threats": threats,
        "timeline": packets_summary["timeline"],
    }
    return jsonify(report)
