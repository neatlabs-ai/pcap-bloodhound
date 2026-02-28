"""
DNS Tunneling Detection Engine.

Identifies covert data channels encoded in DNS subdomain labels.
Tools like ``iodine``, ``dnscat2``, and ``dns2tcp`` encode binary
payloads as high-entropy subdomain strings under an attacker-controlled
base domain.

Detection signals:

*  **Shannon entropy** of the subdomain label (normal ≈ 2.5–3.2 bits;
   tunneling > 3.8 bits).
*  **Subdomain length** (normal < 30 chars; tunneling 40–63 chars).
*  **Unusual query types** — TXT, NULL, and CNAME records are preferred
   by tunneling tools because they carry larger payloads.
"""

from __future__ import annotations

import collections
import logging
import math
import statistics
from typing import Any, Dict, List

from bloodhound.config import DNSTunnelConfig

log = logging.getLogger("bloodhound.detectors.dns_tunnel")


def _shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy in bits for a string.

    Args:
        data: Input string (typically a DNS subdomain label).

    Returns:
        Entropy value in bits.  Higher = more random.
    """
    if not data:
        return 0.0
    freq = collections.Counter(data)
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in freq.values()
    )


def detect_dns_tunneling(
    dns_queries: List[Dict[str, Any]],
    config: DNSTunnelConfig | None = None,
) -> List[Dict[str, Any]]:
    """Entropy-score DNS queries to detect tunneling activity.

    Args:
        dns_queries: List of query dicts with keys:
            ``qname`` (str), ``qtype`` (str), ``src`` (str),
            ``dst`` (str), ``timestamp`` (float).
        config: Detection thresholds.  Uses defaults if *None*.

    Returns:
        List of finding dicts sorted by average entropy (highest
        first).  Each dict contains:

        * ``domain`` — base domain under which tunneling was detected
        * ``query_count`` — total queries to this domain
        * ``suspicious_count`` — queries exceeding thresholds
        * ``avg_entropy`` — mean entropy of suspicious subdomains
        * ``txt_record_queries`` — count of TXT/NULL/CNAME queries
        * ``severity`` — ``CRITICAL`` / ``HIGH`` / ``MEDIUM``
        * ``sample_queries`` — up to 5 example full queries
        * ``estimated_data_bytes`` — total subdomain character count
    """
    if config is None:
        config = DNSTunnelConfig()

    # Aggregate statistics per base domain
    domain_stats: Dict[str, Dict[str, Any]] = collections.defaultdict(
        lambda: {
            "queries": [],
            "total_length": 0,
            "txt_count": 0,
            "max_entropy": 0.0,
            "timestamps": [],
        }
    )

    for query in dns_queries:
        qname = query.get("qname", "")
        parts = qname.rstrip(".").split(".")
        if len(parts) < 3:
            continue  # Need at least subdomain.domain.tld

        base_domain = ".".join(parts[-2:])
        subdomain = ".".join(parts[:-2])
        entropy = _shannon_entropy(subdomain.replace(".", ""))
        qtype = query.get("qtype", "A")

        stats = domain_stats[base_domain]
        stats["queries"].append(
            {
                "full_query": qname,
                "subdomain": subdomain,
                "entropy": entropy,
                "length": len(subdomain),
                "qtype": qtype,
                "timestamp": query.get("timestamp", 0),
            }
        )
        stats["total_length"] += len(subdomain)
        if qtype in ("TXT", "NULL", "CNAME", "MX"):
            stats["txt_count"] += 1
        stats["max_entropy"] = max(stats["max_entropy"], entropy)
        stats["timestamps"].append(query.get("timestamp", 0))

    # Evaluate each base domain
    findings: List[Dict[str, Any]] = []

    for domain, stats in domain_stats.items():
        suspicious = [
            q
            for q in stats["queries"]
            if (
                q["entropy"] > config.entropy_threshold
                or q["length"] > config.length_threshold
            )
        ]

        if len(suspicious) < config.min_suspicious_queries:
            continue

        avg_entropy = statistics.mean([q["entropy"] for q in suspicious])
        avg_length = statistics.mean([q["length"] for q in suspicious])

        # Severity assignment
        if avg_entropy > 4.0 and stats["txt_count"] > 5:
            severity = "CRITICAL"
        elif avg_entropy > config.entropy_threshold or avg_length > 60:
            severity = "HIGH"
        else:
            severity = "MEDIUM"

        finding = {
            "domain": domain,
            "query_count": len(stats["queries"]),
            "suspicious_count": len(suspicious),
            "avg_entropy": round(avg_entropy, 3),
            "avg_subdomain_length": round(avg_length, 1),
            "max_entropy": round(stats["max_entropy"], 3),
            "txt_record_queries": stats["txt_count"],
            "severity": severity,
            "sample_queries": [q["full_query"] for q in suspicious[:5]],
            "estimated_data_bytes": stats["total_length"],
            "timestamps": stats["timestamps"],
        }

        log.info(
            "DNS tunnel candidate: %s  queries=%d  avg_entropy=%.3f  [%s]",
            domain,
            len(stats["queries"]),
            avg_entropy,
            severity,
        )
        findings.append(finding)

    findings.sort(key=lambda x: x["avg_entropy"], reverse=True)
    return findings
