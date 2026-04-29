"""
PCAP parser.

Reads a packet capture file with Scapy and returns a structured summary
that downstream threat detection / summarization components can use.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Dict, List

from scapy.layers.dot11 import (
    Dot11,
    Dot11Beacon,
    Dot11Deauth,
    Dot11Disas,
    Dot11ProbeReq,
    Dot11ProbeResp,
)
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet


def _safe_attr(pkt: Packet, layer, attr: str, default=None):
    try:
        if pkt.haslayer(layer):
            return getattr(pkt[layer], attr, default)
    except Exception:
        pass
    return default


def _open_capture(path: str):
    """Return a streaming reader for pcap or pcapng files."""
    with open(path, "rb") as f:
        magic = f.read(4)
    if magic == b"\x0a\x0d\x0d\x0a":
        from scapy.utils import PcapNgReader
        return PcapNgReader(path)
    from scapy.utils import PcapReader
    return PcapReader(path)


def parse_pcap(path: str) -> Dict[str, Any]:
    """Parse a pcap/pcapng file and return a summary dict."""
    proto_counts: Counter = Counter()
    src_ips: Counter = Counter()
    dst_ips: Counter = Counter()
    src_macs: Counter = Counter()
    dst_ports: Counter = Counter()

    # WiFi-specific
    deauth_count = 0
    disassoc_count = 0
    beacon_ssids: Counter = Counter()
    probe_requests: Counter = Counter()
    beacons_per_mac: defaultdict = defaultdict(set)

    # ARP tracking (for ARP spoof detection)
    arp_pairs: defaultdict = defaultdict(set)  # ip -> {mac1, mac2, ...}

    # Port scan tracking (src_ip -> set(dst_ports))
    src_to_ports: defaultdict = defaultdict(set)

    # Timeline buckets (per-second packet count)
    timeline: defaultdict = defaultdict(int)

    first_ts = None
    last_ts = None
    total = 0

    with _open_capture(path) as reader:
        for pkt in reader:
            total += 1
            ts = float(getattr(pkt, "time", 0) or 0)
            if first_ts is None or ts < first_ts:
                first_ts = ts
            if last_ts is None or ts > last_ts:
                last_ts = ts
            timeline[int(ts)] += 1

            # Layer 2 / Ethernet
            if pkt.haslayer(Ether):
                src_macs[pkt[Ether].src] += 1

            # WiFi (802.11)
            if pkt.haslayer(Dot11):
                proto_counts["802.11"] += 1
                d11 = pkt[Dot11]
                if d11.addr2:
                    src_macs[d11.addr2] += 1
                if pkt.haslayer(Dot11Deauth):
                    deauth_count += 1
                if pkt.haslayer(Dot11Disas):
                    disassoc_count += 1
                if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
                    ssid = None
                    try:
                        ssid = pkt.info.decode(errors="ignore") if pkt.info else None
                    except Exception:
                        ssid = None
                    if ssid:
                        beacon_ssids[ssid] += 1
                        if d11.addr2:
                            beacons_per_mac[d11.addr2].add(ssid)
                if pkt.haslayer(Dot11ProbeReq):
                    try:
                        ssid = pkt.info.decode(errors="ignore") if pkt.info else ""
                    except Exception:
                        ssid = ""
                    probe_requests[ssid or "<broadcast>"] += 1

            # ARP
            if pkt.haslayer(ARP):
                proto_counts["ARP"] += 1
                arp = pkt[ARP]
                if arp.psrc and arp.hwsrc:
                    arp_pairs[arp.psrc].add(arp.hwsrc)

            # IP
            if pkt.haslayer(IP):
                proto_counts["IP"] += 1
                src_ips[pkt[IP].src] += 1
                dst_ips[pkt[IP].dst] += 1

            # TCP / UDP
            if pkt.haslayer(TCP):
                proto_counts["TCP"] += 1
                dport = pkt[TCP].dport
                dst_ports[dport] += 1
                if pkt.haslayer(IP):
                    src_to_ports[pkt[IP].src].add(dport)
            if pkt.haslayer(UDP):
                proto_counts["UDP"] += 1
                dport = pkt[UDP].dport
                dst_ports[dport] += 1
                if pkt.haslayer(IP):
                    src_to_ports[pkt[IP].src].add(dport)

    duration = (last_ts - first_ts) if (first_ts and last_ts) else 0

    # Top talkers
    top_talkers = {
        "src_ips": src_ips.most_common(10),
        "dst_ips": dst_ips.most_common(10),
        "src_macs": src_macs.most_common(10),
        "dst_ports": dst_ports.most_common(10),
    }

    # WiFi summary
    wifi_summary = {
        "deauth_frames": deauth_count,
        "disassoc_frames": disassoc_count,
        "unique_ssids": len(beacon_ssids),
        "top_ssids": beacon_ssids.most_common(10),
        "top_probe_requests": probe_requests.most_common(10),
        "beacons_per_mac": {
            mac: len(ssids) for mac, ssids in beacons_per_mac.items()
        },
    }

    # Sorted timeline list
    timeline_sorted = sorted(timeline.items())
    timeline_list = [
        {"t": int(t - (first_ts or 0)), "count": c} for t, c in timeline_sorted
    ]

    return {
        "stats": {
            "total_packets": total,
            "duration_seconds": round(duration, 2),
            "first_timestamp": first_ts,
            "last_timestamp": last_ts,
            "unique_src_ips": len(src_ips),
            "unique_dst_ips": len(dst_ips),
            "unique_src_macs": len(src_macs),
        },
        "protocol_counts": dict(proto_counts),
        "top_talkers": top_talkers,
        "wifi_summary": wifi_summary,
        "arp_pairs": {ip: list(macs) for ip, macs in arp_pairs.items()},
        "src_to_ports": {ip: list(ports) for ip, ports in src_to_ports.items()},
        "timeline": timeline_list,
    }
