"""
JSON Report Exporter.

Produces a structured JSON report from analysis results, stripping
non-serialisable fields (raw interval/timestamp arrays) while
preserving all finding data needed for incident response.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any, Dict, List

from bloodhound.config import APP_AUTHOR, APP_NAME, __version__

# Fields to exclude from JSON (large arrays useful only for charts)
_EXCLUDE_KEYS = {"intervals", "timestamps"}


def export_json(
    results: Dict[str, List[Dict[str, Any]]],
    stats: Dict[str, Any],
    source_file: str,
    output_path: str,
) -> str:
    """Write analysis results to a JSON report file.

    Args:
        results: Detection findings keyed by category name.
        stats: Capture statistics dictionary.
        source_file: Original PCAP filename (for attribution).
        output_path: Destination file path.

    Returns:
        The *output_path* written to (for confirmation messages).
    """
    report = {
        "tool": f"{APP_NAME} v{__version__}",
        "generated_by": APP_AUTHOR,
        "timestamp": datetime.now().isoformat(),
        "source_file": os.path.basename(source_file),
        "capture_stats": {
            k: v
            for k, v in stats.items()
            if k != "protocols"
        },
        "findings": {},
    }

    for category, findings in results.items():
        cleaned: List[Dict[str, Any]] = []
        for finding in findings:
            item = {
                k: v
                for k, v in finding.items()
                if k not in _EXCLUDE_KEYS
                and isinstance(v, (str, int, float, bool, type(None), list))
            }
            cleaned.append(item)
        report["findings"][category] = cleaned

    with open(output_path, "w", encoding="utf-8") as fp:
        json.dump(report, fp, indent=2, ensure_ascii=False)

    return output_path
