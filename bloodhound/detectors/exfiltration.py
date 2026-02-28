"""
Data Exfiltration Profiling Engine.

Identifies large, asymmetric outbound data transfers that may indicate
data theft.  Detection is based on two complementary signals:

*  **Volume threshold** — outbound bytes exceed a configurable floor
   (default 1 MB).
*  **Asymmetry ratio** — the out/in byte ratio exceeds a threshold
   (default 5:1), indicating the connection is mostly one-directional.

An additional statistical check flags flows whose outbound volume
is a 3× outlier relative to the 75th-percentile across all
destination IPs, catching exfiltration even when individual flows
are below the absolute threshold.
"""

from __future__ import annotations

import collections
import logging
from typing import Any, Dict, List, Tuple

from bloodhound.config import ExfilConfig

log = logging.getLogger("bloodhound.detectors.exfiltration")

# Type alias for a flow key
FlowKey = Tuple[str, str, int]


def detect_data_exfil(
    flow_volumes: Dict[FlowKey, Dict[str, Any]],
    config: ExfilConfig | None = None,
) -> List[Dict[str, Any]]:
    """Profile network flows for data exfiltration signatures.

    Args:
        flow_volumes: Mapping of ``(src_ip, dst_ip, dst_port)`` to
            a stats dict with keys: ``bytes_out``, ``bytes_in``,
            ``packets_out``, ``duration``, ``first_seen``,
            ``last_seen``.
        config: Detection thresholds.  Uses defaults if *None*.

    Returns:
        List of finding dicts sorted by outbound bytes (descending).
        Each dict contains:

        * ``src``, ``dst``, ``dst_port`` — flow identity
        * ``bytes_out``, ``bytes_in`` — byte counts
        * ``ratio`` — out/in ratio
        * ``severity`` — ``CRITICAL`` / ``HIGH`` / ``MEDIUM``
        * ``bandwidth_kbps`` — estimated throughput
    """
    if config is None:
        config = ExfilConfig()

    findings: List[Dict[str, Any]] = []

    # Aggregate outbound bytes per destination IP for outlier detection
    dst_bytes: Dict[str, int] = collections.defaultdict(int)
    for key, stats in flow_volumes.items():
        dst_bytes[key[1]] += stats["bytes_out"]

    if not dst_bytes:
        return findings

    # Compute the 75th-percentile for outlier comparison
    byte_values = sorted(dst_bytes.values())
    p75_index = int(0.75 * len(byte_values))
    p75 = byte_values[p75_index] if len(byte_values) >= 3 else max(byte_values)

    for key, stats in flow_volumes.items():
        bytes_out = stats["bytes_out"]
        bytes_in = stats["bytes_in"]
        ratio = bytes_out / max(bytes_in, 1)

        is_large = bytes_out > config.bytes_threshold
        is_asymmetric = ratio > config.ratio_threshold
        is_outlier = (
            bytes_out > p75 * config.outlier_multiplier if p75 > 0 else False
        )

        if not ((is_large and is_asymmetric) or (is_large and is_outlier)):
            continue

        # Severity assignment
        if bytes_out > 10_000_000:
            severity = "CRITICAL"
        elif bytes_out > 5_000_000:
            severity = "HIGH"
        else:
            severity = "MEDIUM"

        duration = max(stats.get("duration", 1), 1)
        finding = {
            "src": key[0],
            "dst": key[1],
            "dst_port": key[2],
            "bytes_out": bytes_out,
            "bytes_in": bytes_in,
            "ratio": round(ratio, 2),
            "severity": severity,
            "packets_out": stats.get("packets_out", 0),
            "duration_sec": stats.get("duration", 0),
            "bandwidth_kbps": round(bytes_out * 8 / duration / 1000, 1),
            "first_seen": stats.get("first_seen", ""),
            "last_seen": stats.get("last_seen", ""),
        }

        log.warning(
            "Exfil candidate: %s → %s:%d  out=%s  ratio=%.1f:1  [%s]",
            key[0],
            key[1],
            key[2],
            _fmt_bytes(bytes_out),
            ratio,
            severity,
        )
        findings.append(finding)

    findings.sort(key=lambda x: x["bytes_out"], reverse=True)
    return findings


def _fmt_bytes(num_bytes: int) -> str:
    """Format byte count as human-readable string.

    Args:
        num_bytes: Raw byte count.

    Returns:
        Formatted string with appropriate unit (B/KB/MB/GB).
    """
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024:
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"
