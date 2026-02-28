"""
PCAP Analysis Orchestrator.

Reads a PCAP/PCAPNG file, extracts flow metadata, DNS queries, and
TCP payloads, then dispatches to each detection engine and aggregates
results.

This module is intentionally decoupled from the GUI so it can be
driven by the CLI, imported as a library, or tested headlessly.
"""

from __future__ import annotations

import collections
import logging
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from scapy.all import DNS, DNSQR, IP, IPv6, Raw, TCP, UDP, rdpcap

from bloodhound.config import DetectionConfig
from bloodhound.detectors import (
    detect_beaconing,
    detect_data_exfil,
    detect_dns_tunneling,
    extract_cleartext_creds,
    extract_ntlm_hashes,
)

log = logging.getLogger("bloodhound.analyzer")

# Callback type aliases
ProgressCallback = Callable[[int, str], None]
StatusCallback = Callable[[str], None]

# DNS query-type lookup table
QTYPE_MAP: Dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
    257: "CAA",
}


def _noop_progress(pct: int, msg: str) -> None:
    """Default no-op progress callback."""


def _noop_status(msg: str) -> None:
    """Default no-op status callback."""


class CaptureStats:
    """Mutable container for capture-level statistics.

    Attributes are populated incrementally during packet processing
    and finalised by :meth:`finalize`.
    """

    def __init__(self) -> None:
        self.total_packets: int = 0
        self.tcp_packets: int = 0
        self.udp_packets: int = 0
        self.dns_queries: int = 0
        self.http_packets: int = 0
        self.unique_src_ips: set = set()
        self.unique_dst_ips: set = set()
        self.first_timestamp: Optional[float] = None
        self.last_timestamp: Optional[float] = None
        self.total_bytes: int = 0
        self.protocols: collections.Counter = collections.Counter()

    def update_timestamp(self, ts: float) -> None:
        """Track capture time bounds."""
        if self.first_timestamp is None or ts < self.first_timestamp:
            self.first_timestamp = ts
        if self.last_timestamp is None or ts > self.last_timestamp:
            self.last_timestamp = ts

    def finalize(self) -> Dict[str, Any]:
        """Return a serialisable summary dict."""
        duration = 0.0
        if self.first_timestamp and self.last_timestamp:
            duration = round(
                self.last_timestamp - self.first_timestamp, 2
            )
        return {
            "total_packets": self.total_packets,
            "tcp_packets": self.tcp_packets,
            "udp_packets": self.udp_packets,
            "dns_queries": self.dns_queries,
            "http_packets": self.http_packets,
            "unique_src_ips": len(self.unique_src_ips),
            "unique_dst_ips": len(self.unique_dst_ips),
            "total_bytes": self.total_bytes,
            "capture_duration": duration,
            "top_protocols": self.protocols.most_common(15),
        }


class PcapAnalyzer:
    """Orchestrates end-to-end analysis of a PCAP file.

    Args:
        filepath: Path to a ``.pcap`` or ``.pcapng`` file.
        config: Detection thresholds.  Uses defaults if *None*.
        progress_cb: Called with ``(percent, message)`` during analysis.
        status_cb: Called with a status string for the UI.

    Example::

        analyzer = PcapAnalyzer("capture.pcap")
        results, stats = analyzer.analyze()
        print(results["beaconing"])
    """

    def __init__(
        self,
        filepath: str,
        config: DetectionConfig | None = None,
        progress_cb: ProgressCallback | None = None,
        status_cb: StatusCallback | None = None,
    ) -> None:
        self.filepath = filepath
        self.config = config or DetectionConfig()
        self.progress_cb = progress_cb or _noop_progress
        self.status_cb = status_cb or _noop_status

    def analyze(self) -> Tuple[Dict[str, List], Dict[str, Any]]:
        """Run full analysis pipeline.

        Returns:
            Tuple of ``(results_dict, stats_dict)`` where
            *results_dict* maps category names to finding lists.

        Raises:
            RuntimeError: If the PCAP cannot be read.
        """
        self.status_cb("Loading PCAP file...")
        self.progress_cb(0, "Reading packets...")

        # --- Phase 1: Packet ingestion ---
        outbound_flows, dns_queries, tcp_payloads, flow_volumes, stats = (
            self._ingest_packets()
        )

        # --- Phase 2: Detection ---
        results: Dict[str, List] = {}

        self.progress_cb(82, "Detecting beaconing patterns...")
        self.status_cb("Analysing beaconing patterns...")
        results["beaconing"] = detect_beaconing(
            outbound_flows, self.config.beaconing
        )

        self.progress_cb(87, "Scanning for DNS tunneling...")
        self.status_cb("Entropy-scoring DNS queries...")
        results["dns_tunneling"] = detect_dns_tunneling(
            dns_queries, self.config.dns_tunnel
        )

        self.progress_cb(91, "Extracting NTLM hashes...")
        self.status_cb("Hunting NTLM auth on the wire...")
        results["ntlm_hashes"] = extract_ntlm_hashes(
            tcp_payloads, self.config.ntlm
        )

        self.progress_cb(94, "Finding cleartext credentials...")
        self.status_cb("Scanning for cleartext credentials...")
        results["cleartext_creds"] = extract_cleartext_creds(
            tcp_payloads, self.config.credentials
        )

        self.progress_cb(97, "Profiling data exfiltration...")
        self.status_cb("Identifying exfil signatures...")
        results["data_exfil"] = detect_data_exfil(
            flow_volumes, self.config.exfil
        )

        final_stats = stats.finalize()
        total_findings = sum(len(v) for v in results.values())

        self.progress_cb(100, "Analysis complete")
        self.status_cb("Analysis complete")
        log.info(
            "Analysis finished: %d packets, %d findings",
            final_stats["total_packets"],
            total_findings,
        )

        return results, final_stats

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _ingest_packets(self) -> Tuple:
        """Read the PCAP and populate data structures for detectors.

        Returns:
            Tuple of (outbound_flows, dns_queries, tcp_payloads,
            flow_volumes, CaptureStats).
        """
        try:
            packets = rdpcap(self.filepath)
            total_pkts = len(packets)
        except Exception as exc:
            raise RuntimeError(f"Failed to read PCAP: {exc}") from exc

        self.progress_cb(10, f"Analysing {total_pkts:,} packets...")

        stats = CaptureStats()
        outbound_flows: Dict[Tuple, List[float]] = collections.defaultdict(
            list
        )
        dns_queries: List[Dict[str, Any]] = []
        tcp_payloads: List[Dict[str, Any]] = []
        flow_volumes: Dict[Tuple, Dict[str, Any]] = collections.defaultdict(
            lambda: {
                "bytes_out": 0,
                "bytes_in": 0,
                "packets_out": 0,
                "first_seen": None,
                "last_seen": None,
                "duration": 0,
            }
        )

        for idx, pkt in enumerate(packets):
            if idx % 500 == 0:
                pct = 10 + int((idx / max(total_pkts, 1)) * 70)
                self.progress_cb(
                    pct, f"Processing packet {idx:,}/{total_pkts:,}"
                )

            stats.total_packets += 1
            ts = float(pkt.time)
            stats.update_timestamp(ts)

            # Extract IP layer
            ip_layer = None
            if IP in pkt:
                ip_layer = pkt[IP]
            elif IPv6 in pkt:
                ip_layer = pkt[IPv6]
            if ip_layer is None:
                continue

            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            pkt_len = len(pkt)
            stats.total_bytes += pkt_len
            stats.unique_src_ips.add(src_ip)
            stats.unique_dst_ips.add(dst_ip)

            if TCP in pkt:
                self._process_tcp(
                    pkt, ts, src_ip, dst_ip, pkt_len,
                    stats, outbound_flows, tcp_payloads, flow_volumes,
                )
            elif UDP in pkt:
                self._process_udp(
                    pkt, ts, src_ip, dst_ip, pkt_len,
                    stats, outbound_flows, flow_volumes,
                )

            # DNS query extraction
            if DNS in pkt and pkt[DNS].qr == 0 and DNSQR in pkt:
                stats.dns_queries += 1
                qname = pkt[DNS][DNSQR].qname.decode(
                    "utf-8", errors="ignore"
                )
                qtype_num = pkt[DNS][DNSQR].qtype
                dns_queries.append(
                    {
                        "qname": qname,
                        "qtype": QTYPE_MAP.get(qtype_num, str(qtype_num)),
                        "src": src_ip,
                        "dst": dst_ip,
                        "timestamp": ts,
                    }
                )

        # Compute flow durations
        for vol in flow_volumes.values():
            if vol["first_seen"] and vol["last_seen"]:
                try:
                    t1 = datetime.fromisoformat(vol["first_seen"])
                    t2 = datetime.fromisoformat(vol["last_seen"])
                    vol["duration"] = (t2 - t1).total_seconds()
                except (ValueError, TypeError):
                    pass

        return outbound_flows, dns_queries, tcp_payloads, flow_volumes, stats

    @staticmethod
    def _process_tcp(
        pkt: Any,
        ts: float,
        src_ip: str,
        dst_ip: str,
        pkt_len: int,
        stats: CaptureStats,
        outbound_flows: Dict,
        tcp_payloads: List,
        flow_volumes: Dict,
    ) -> None:
        """Process a single TCP packet."""
        stats.tcp_packets += 1
        tcp = pkt[TCP]
        sport, dport = tcp.sport, tcp.dport
        stats.protocols[f"TCP/{dport}"] += 1

        flow_key = (src_ip, dst_ip, dport)
        outbound_flows[flow_key].append(ts)

        vol = flow_volumes[flow_key]
        vol["bytes_out"] += pkt_len
        vol["packets_out"] += 1
        ts_iso = datetime.fromtimestamp(ts).isoformat()
        if vol["first_seen"] is None:
            vol["first_seen"] = ts_iso
        vol["last_seen"] = ts_iso

        # Track reverse direction bytes
        flow_volumes[(dst_ip, src_ip, sport)]["bytes_in"] += pkt_len

        # Extract payloads for credential / NTLM scanning
        if Raw in pkt:
            payload = bytes(pkt[Raw].load)
            if len(payload) > 4:
                tcp_payloads.append(
                    {
                        "src": src_ip,
                        "dst": dst_ip,
                        "sport": sport,
                        "dport": dport,
                        "payload": payload,
                        "timestamp": ts_iso,
                    }
                )
            if dport in (80, 8080, 8000, 8888) or sport in (80, 8080):
                stats.http_packets += 1

    @staticmethod
    def _process_udp(
        pkt: Any,
        ts: float,
        src_ip: str,
        dst_ip: str,
        pkt_len: int,
        stats: CaptureStats,
        outbound_flows: Dict,
        flow_volumes: Dict,
    ) -> None:
        """Process a single UDP packet."""
        stats.udp_packets += 1
        udp = pkt[UDP]
        dport = udp.dport
        stats.protocols[f"UDP/{dport}"] += 1

        flow_key = (src_ip, dst_ip, dport)
        outbound_flows[flow_key].append(ts)
        flow_volumes[flow_key]["bytes_out"] += pkt_len
        flow_volumes[flow_key]["packets_out"] += 1
