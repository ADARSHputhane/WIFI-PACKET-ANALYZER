"""Quick sanity tests for the heuristic threat detector."""
from app.utils.threat_detector import detect_threats


CFG = {
    "DEAUTH_THRESHOLD": 20,
    "ARP_SPOOF_THRESHOLD": 5,
    "PORT_SCAN_THRESHOLD": 50,
    "BEACON_FLOOD_THRESHOLD": 100,
    "WINDOW_SECONDS": 60,
}


def _empty_summary():
    return {
        "stats": {"total_packets": 100, "duration_seconds": 5, "unique_src_ips": 1, "unique_src_macs": 1, "unique_dst_ips": 1},
        "protocol_counts": {"IP": 100},
        "top_talkers": {"src_ips": [], "dst_ips": [], "src_macs": [], "dst_ports": []},
        "wifi_summary": {
            "deauth_frames": 0, "disassoc_frames": 0,
            "unique_ssids": 0, "top_ssids": [], "top_probe_requests": [],
            "beacons_per_mac": {},
        },
        "arp_pairs": {},
        "src_to_ports": {},
        "timeline": [],
    }


def test_no_threats_returns_placeholder():
    findings = detect_threats(_empty_summary(), CFG)
    assert len(findings) == 1
    assert "No High-Confidence" in findings[0]["name"]


def test_deauth_detected():
    s = _empty_summary()
    s["wifi_summary"]["deauth_frames"] = 50
    findings = detect_threats(s, CFG)
    names = [f["name"] for f in findings]
    assert "Deauthentication Attack" in names


def test_arp_spoof_detected():
    s = _empty_summary()
    s["arp_pairs"] = {"192.168.1.1": ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"]}
    findings = detect_threats(s, CFG)
    names = [f["name"] for f in findings]
    assert "ARP Spoofing / Cache Poisoning" in names


def test_port_scan_detected():
    s = _empty_summary()
    s["src_to_ports"] = {"10.0.0.5": list(range(60))}
    findings = detect_threats(s, CFG)
    names = [f["name"] for f in findings]
    assert "Port Scan" in names
