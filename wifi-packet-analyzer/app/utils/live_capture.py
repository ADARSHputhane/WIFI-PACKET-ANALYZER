"""Thread-safe live packet capture using Scapy."""
from __future__ import annotations

import threading
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional


class LiveCaptureState:
    """Accumulates packet stats from a running Scapy sniff in a background thread."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.running = True
        self.error: Optional[str] = None
        self.packet_count = 0
        self.proto_counts: Counter = Counter()
        self.src_ips: Counter = Counter()
        self.dst_ips: Counter = Counter()
        self.dst_ports: Counter = Counter()
        self.src_macs: Counter = Counter()
        self.deauth_count = 0
        self.disassoc_count = 0
        self.arp_pairs: defaultdict = defaultdict(set)
        self.src_to_ports: defaultdict = defaultdict(set)
        self.first_ts: Optional[float] = None
        self.last_ts: Optional[float] = None
        self._per_second: defaultdict = defaultdict(int)

    def process_packet(self, pkt) -> None:
        if not self.running:
            return
        try:
            self._process(pkt)
        except Exception:
            pass

    def _process(self, pkt) -> None:
        from scapy.layers.dot11 import Dot11, Dot11Deauth, Dot11Disas
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.l2 import ARP, Ether

        with self._lock:
            ts = float(getattr(pkt, "time", 0) or 0)
            if self.first_ts is None:
                self.first_ts = ts
            self.last_ts = ts
            self._per_second[int(ts)] += 1
            self.packet_count += 1

            if pkt.haslayer(Ether):
                self.src_macs[pkt[Ether].src] += 1

            if pkt.haslayer(Dot11):
                self.proto_counts["802.11"] += 1
                d11 = pkt[Dot11]
                if d11.addr2:
                    self.src_macs[d11.addr2] += 1
                if pkt.haslayer(Dot11Deauth):
                    self.deauth_count += 1
                if pkt.haslayer(Dot11Disas):
                    self.disassoc_count += 1

            if pkt.haslayer(ARP):
                self.proto_counts["ARP"] += 1
                arp = pkt[ARP]
                if arp.psrc and arp.hwsrc:
                    self.arp_pairs[arp.psrc].add(arp.hwsrc)

            if pkt.haslayer(IP):
                self.proto_counts["IP"] += 1
                self.src_ips[pkt[IP].src] += 1
                self.dst_ips[pkt[IP].dst] += 1

            if pkt.haslayer(TCP):
                self.proto_counts["TCP"] += 1
                dport = pkt[TCP].dport
                self.dst_ports[dport] += 1
                if pkt.haslayer(IP):
                    self.src_to_ports[pkt[IP].src].add(dport)
            elif pkt.haslayer(UDP):
                self.proto_counts["UDP"] += 1
                dport = pkt[UDP].dport
                self.dst_ports[dport] += 1
                if pkt.haslayer(IP):
                    self.src_to_ports[pkt[IP].src].add(dport)

    def stop(self) -> None:
        with self._lock:
            self.running = False

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            duration = (
                round(self.last_ts - self.first_ts, 2)
                if self.first_ts and self.last_ts
                else 0
            )
            sorted_tl = sorted(self._per_second.items())
            timeline = [
                {"t": int(t - (self.first_ts or 0)), "count": c}
                for t, c in sorted_tl[-60:]
            ]
            return {
                "running": self.running,
                "error": self.error,
                "packet_count": self.packet_count,
                "duration_seconds": duration,
                "unique_src_ips": len(self.src_ips),
                "protocols": dict(self.proto_counts),
                "top_src_ips": self.src_ips.most_common(5),
                "top_dst_ports": [(str(p), c) for p, c in self.dst_ports.most_common(5)],
                "deauth_frames": self.deauth_count,
                "timeline": timeline,
            }

    def to_pcap_summary(self) -> Dict[str, Any]:
        """Convert accumulated data to the same format expected by detect_threats."""
        with self._lock:
            duration = (
                round(self.last_ts - self.first_ts, 2)
                if self.first_ts and self.last_ts
                else 0
            )
            sorted_tl = sorted(self._per_second.items())
            timeline = [
                {"t": int(t - (self.first_ts or 0)), "count": c}
                for t, c in sorted_tl
            ]
            return {
                "stats": {
                    "total_packets": self.packet_count,
                    "duration_seconds": duration,
                    "first_timestamp": self.first_ts,
                    "last_timestamp": self.last_ts,
                    "unique_src_ips": len(self.src_ips),
                    "unique_dst_ips": len(self.dst_ips),
                    "unique_src_macs": len(self.src_macs),
                },
                "protocol_counts": dict(self.proto_counts),
                "top_talkers": {
                    "src_ips": self.src_ips.most_common(10),
                    "dst_ips": self.dst_ips.most_common(10),
                    "src_macs": self.src_macs.most_common(10),
                    "dst_ports": self.dst_ports.most_common(10),
                },
                "wifi_summary": {
                    "deauth_frames": self.deauth_count,
                    "disassoc_frames": self.disassoc_count,
                    "unique_ssids": 0,
                    "top_ssids": [],
                    "top_probe_requests": [],
                    "beacons_per_mac": {},
                },
                "arp_pairs": {ip: list(macs) for ip, macs in self.arp_pairs.items()},
                "src_to_ports": {
                    ip: list(ports) for ip, ports in self.src_to_ports.items()
                },
                "timeline": timeline,
            }


# ── Module-level singleton (one capture at a time) ──────────────────────────
_state_lock = threading.Lock()
_current_state: Optional[LiveCaptureState] = None


# Adapters that serve no purpose for real traffic capture
_SKIP_DESCRIPTIONS = (
    "wan miniport (ip)",
    "wan miniport (ipv6)",
    "wan miniport (sstp)",
    "wan miniport (l2tp)",
    "wan miniport (pptp)",
    "wan miniport (pppoe)",
    "wan miniport (ikev2)",
    "microsoft teredo",
    "microsoft isatap",
    "6to4 adapter",
    "software loopback",
    "npf_loopback",
)

# Virtual adapters to deprioritise (show at bottom, not hidden)
_VIRTUAL_PATTERNS = (
    "microsoft wi-fi direct",
    "microsoft hosted",
    "virtual",
    "vmware",
    "virtualbox",
    "hyper-v",
)


def _iface_priority(entry: Dict[str, str]) -> int:
    """Return sort key: 0 = physical with IP, 1 = physical no IP, 2 = virtual."""
    name_l = entry["name"].lower()
    if any(p in name_l for p in _VIRTUAL_PATTERNS):
        return 2
    return 0 if entry["ip"] else 1


def get_interfaces() -> List[Dict[str, str]]:
    """Return capturable network interfaces, physical adapters first."""
    result: List[Dict[str, str]] = []

    # Primary: Scapy conf.ifaces (populated when Npcap is installed)
    try:
        from scapy.all import conf
        for iface_id, iface in conf.ifaces.items():
            desc = str(getattr(iface, "description", "") or "")
            friendly = str(getattr(iface, "name", "") or "")
            # Skip tunnels / loopback
            if any(p in desc.lower() for p in _SKIP_DESCRIPTIONS):
                continue
            display = desc if desc else (friendly if friendly else str(iface_id))
            if friendly and friendly != desc:
                display = f"{friendly} — {desc}"
            ip = str(getattr(iface, "ip", "") or "")
            mac = str(getattr(iface, "mac", "") or "")

            # Use the NPF device path that Npcap actually accepts for capture.
            # Scapy stores this as network_name, e.g. \Device\NPF_{GUID}.
            # Fall back to constructing it from the GUID dict key.
            capture_id = (
                getattr(iface, "network_name", None)
                or getattr(iface, "pcap_name", None)
            )
            if not capture_id:
                guid = str(iface_id)
                capture_id = (
                    f"\\Device\\NPF_{guid}"
                    if guid.startswith("{") and guid.endswith("}")
                    else guid
                )

            result.append({"id": capture_id, "name": display, "ip": ip, "mac": mac})

        if result:
            result.sort(key=_iface_priority)
            return result
    except Exception:
        pass

    # Fallback: bare get_if_list names
    try:
        from scapy.all import get_if_list
        for iface in get_if_list():
            if not any(p in iface.lower() for p in _SKIP_DESCRIPTIONS):
                result.append({"id": iface, "name": iface, "ip": "", "mac": ""})
        if result:
            return result
    except Exception:
        pass

    return result


def start_capture(iface: str) -> LiveCaptureState:
    global _current_state
    with _state_lock:
        if _current_state and _current_state.running:
            _current_state.stop()
        state = LiveCaptureState()
        _current_state = state

    def _run() -> None:
        from scapy.all import sniff
        while state.running:
            try:
                sniff(
                    iface=iface,
                    prn=state.process_packet,
                    store=False,
                    timeout=2,
                )
            except Exception as e:
                with state._lock:
                    state.error = str(e) or type(e).__name__
                    state.running = False
                break

    threading.Thread(target=_run, daemon=True).start()
    return state


def stop_capture() -> Optional[LiveCaptureState]:
    global _current_state
    with _state_lock:
        state = _current_state
        _current_state = None
    if state:
        state.stop()
    return state


def get_current_state() -> Optional[LiveCaptureState]:
    with _state_lock:
        return _current_state
