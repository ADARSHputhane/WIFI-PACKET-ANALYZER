"""
Threat detection.

Heuristic-based detection of common WiFi & network attacks from a parsed
PCAP summary. Each finding is returned as a dict so the UI can render
severity-coloured cards and the Hugging Face summarizer can describe it.
"""
from __future__ import annotations

from typing import Any, Dict, List


def _finding(
    name: str, severity: str, description: str, evidence: Any
) -> Dict[str, Any]:
    return {
        "name": name,
        "severity": severity,  # "low" | "medium" | "high" | "critical"
        "description": description,
        "evidence": evidence,
    }


def detect_threats(summary: Dict[str, Any], cfg) -> List[Dict[str, Any]]:
    """Run all detectors against a parsed pcap summary."""
    findings: List[Dict[str, Any]] = []

    # 1. Deauthentication attack
    deauth = summary["wifi_summary"]["deauth_frames"]
    if deauth >= cfg["DEAUTH_THRESHOLD"]:
        findings.append(
            _finding(
                "Deauthentication Attack",
                "critical",
                (
                    f"{deauth} 802.11 deauthentication frames observed. "
                    "Excessive deauth frames are a classic Wi-Fi DoS / "
                    "evil-twin technique used to kick clients off a "
                    "legitimate AP so they reconnect to a rogue one."
                ),
                {"deauth_frames": deauth},
            )
        )

    # 2. Disassociation flood
    disassoc = summary["wifi_summary"]["disassoc_frames"]
    if disassoc >= cfg["DEAUTH_THRESHOLD"]:
        findings.append(
            _finding(
                "Disassociation Flood",
                "high",
                f"{disassoc} 802.11 disassociation frames observed — likely DoS.",
                {"disassoc_frames": disassoc},
            )
        )

    # 3. ARP spoofing (same IP claimed by multiple MACs)
    arp_pairs = summary.get("arp_pairs", {})
    suspicious_arp = {ip: macs for ip, macs in arp_pairs.items() if len(macs) > 1}
    if len(suspicious_arp) >= 1:
        findings.append(
            _finding(
                "ARP Spoofing / Cache Poisoning",
                "high",
                (
                    f"{len(suspicious_arp)} IP address(es) claimed by multiple MAC "
                    "addresses. This is the hallmark of an ARP-spoofing "
                    "man-in-the-middle attack."
                ),
                suspicious_arp,
            )
        )

    # 4. Port scan
    port_scan_threshold = cfg["PORT_SCAN_THRESHOLD"]
    src_to_ports = summary.get("src_to_ports", {})
    scanners = {
        ip: len(ports)
        for ip, ports in src_to_ports.items()
        if len(ports) >= port_scan_threshold
    }
    if scanners:
        findings.append(
            _finding(
                "Port Scan",
                "medium",
                (
                    f"{len(scanners)} source IP(s) connected to "
                    f"{port_scan_threshold}+ unique destination ports — "
                    "indicative of reconnaissance scanning."
                ),
                scanners,
            )
        )

    # 5. Beacon flood / fake APs
    beacon_threshold = cfg["BEACON_FLOOD_THRESHOLD"]
    beacon_floods = {
        mac: count
        for mac, count in summary["wifi_summary"]["beacons_per_mac"].items()
        if count >= beacon_threshold
    }
    if beacon_floods:
        findings.append(
            _finding(
                "Beacon Flood / Fake APs",
                "medium",
                (
                    f"{len(beacon_floods)} MAC(s) advertising an abnormal number "
                    "of SSIDs. Could indicate a beacon-flood DoS or rogue AP "
                    "framework like mdk3/airbase-ng."
                ),
                beacon_floods,
            )
        )

    # 6. Excessive probe requests (client tracking / known-network sniffing)
    probes = summary["wifi_summary"]["top_probe_requests"]
    total_probes = sum(c for _, c in probes)
    if total_probes > 200:
        findings.append(
            _finding(
                "Heavy Probe-Request Activity",
                "low",
                (
                    f"{total_probes} probe requests captured. Large volumes can "
                    "leak the SSIDs of networks clients have connected to "
                    "before — useful for an attacker building an evil twin."
                ),
                {"top_probes": probes[:10]},
            )
        )

    # 7. Unencrypted traffic prevalence
    proto = summary["protocol_counts"]
    total = max(summary["stats"]["total_packets"], 1)
    plaintext_ports = sum(
        c for p, c in summary["top_talkers"]["dst_ports"]
        if p in (21, 23, 80, 110, 143, 8080)
    )
    if plaintext_ports / total > 0.3:
        findings.append(
            _finding(
                "High Volume of Plaintext Traffic",
                "low",
                (
                    "More than 30% of TCP/UDP traffic is on common plaintext "
                    "ports (HTTP/FTP/Telnet/POP3/IMAP). Credentials and "
                    "session data on these ports are trivially sniffable."
                ),
                {"plaintext_packets": plaintext_ports, "total_packets": total},
            )
        )

    if not findings:
        findings.append(
            _finding(
                "No High-Confidence Threats Detected",
                "low",
                "No heuristic-rule threats were triggered. This does not "
                "guarantee the capture is benign — review traffic manually.",
                {},
            )
        )

    return findings
