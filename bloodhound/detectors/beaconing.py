"""
C2 Beaconing Detection Engine.

Identifies command-and-control beaconing by measuring the regularity
of outbound connection intervals.  Implants like Cobalt Strike, Sliver,
and Mythic call home at fixed intervals with small jitter.  The
coefficient of variation (CV = σ/μ) of inter-arrival times quantifies
that regularity:

*  CV < 0.05  →  nearly metronomic  →  **CRITICAL**
*  CV < 0.10  →  tight jitter       →  **HIGH**
*  CV < 0.15  →  moderate jitter    →  **MEDIUM**

Normal web-browsing traffic typically produces CV > 0.8.
"""

from __future__ import annotations

import logging
import statistics
from datetime import datetime
from typing import Any, Dict, List, Tuple

from bloodhound.config import BeaconingConfig

log = logging.getLogger("bloodhound.detectors.beaconing")

# Type alias for a flow key: (src_ip, dst_ip, dst_port)
FlowKey = Tuple[str, str, int]


def detect_beaconing(
    flows: Dict[FlowKey, List[float]],
    config: BeaconingConfig | None = None,
) -> List[Dict[str, Any]]:
    """Scan outbound flows for periodic beaconing patterns.

    Args:
        flows: Mapping of ``(src_ip, dst_ip, dst_port)`` to a list of
            Unix timestamps representing each observed connection.
        config: Detection thresholds.  Uses defaults if *None*.

    Returns:
        List of finding dicts sorted by CV (most regular first).
        Each dict contains:

        * ``src``, ``dst``, ``dst_port`` — flow identity
        * ``count`` — total connections observed
        * ``mean_interval_sec`` — average seconds between callbacks
        * ``cv`` — coefficient of variation (lower = more suspicious)
        * ``severity`` — ``CRITICAL`` / ``HIGH`` / ``MEDIUM``
        * ``intervals`` — raw interval list (for charting)
        * ``timestamps`` — raw timestamp list
    """
    if config is None:
        config = BeaconingConfig()

    beacons: List[Dict[str, Any]] = []

    for key, timestamps in flows.items():
        if len(timestamps) < config.min_connections:
            continue

        timestamps_sorted = sorted(timestamps)
        intervals = [
            timestamps_sorted[i + 1] - timestamps_sorted[i]
            for i in range(len(timestamps_sorted) - 1)
        ]

        # Filter out sub-second bursts (retransmissions, ACK storms)
        intervals = [iv for iv in intervals if iv > config.min_interval_sec]
        if len(intervals) < config.min_connections - 1:
            continue

        mean_interval = statistics.mean(intervals)
        if mean_interval < 1.0:
            continue  # Sub-second averages are unlikely C2

        stdev_interval = (
            statistics.stdev(intervals) if len(intervals) > 1 else 0.0
        )
        cv = stdev_interval / mean_interval if mean_interval > 0 else 999.0

        if cv > config.cv_threshold:
            continue  # Too irregular to be beaconing

        # Assign severity
        if cv < 0.05:
            severity = "CRITICAL"
        elif cv < 0.10:
            severity = "HIGH"
        else:
            severity = "MEDIUM"

        finding = {
            "src": key[0],
            "dst": key[1],
            "dst_port": key[2],
            "count": len(timestamps_sorted),
            "mean_interval_sec": round(mean_interval, 2),
            "cv": round(cv, 4),
            "first_seen": datetime.fromtimestamp(
                timestamps_sorted[0]
            ).isoformat(),
            "last_seen": datetime.fromtimestamp(
                timestamps_sorted[-1]
            ).isoformat(),
            "duration_min": round(
                (timestamps_sorted[-1] - timestamps_sorted[0]) / 60, 1
            ),
            "severity": severity,
            "intervals": intervals,
            "timestamps": timestamps_sorted,
        }

        log.info(
            "Beacon detected: %s → %s:%d  CV=%.4f  interval=%.1fs  [%s]",
            key[0],
            key[1],
            key[2],
            cv,
            mean_interval,
            severity,
        )
        beacons.append(finding)

    beacons.sort(key=lambda x: x["cv"])
    return beacons
