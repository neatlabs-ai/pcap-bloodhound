"""
Configuration and constants for PCAP Bloodhound.

All tunable detection thresholds, color palettes, and application
metadata are centralized here for easy customization.
"""

from __future__ import annotations

import logging
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

# ---------------------------------------------------------------------------
# Version & metadata
# ---------------------------------------------------------------------------
__version__ = "1.0.0"
APP_NAME = "PCAP Bloodhound"
APP_AUTHOR = "Security 360, LLC DBA NEATLABS™"
APP_DESCRIPTION = "Passive Network Threat Hunter"

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------


def setup_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure and return the application-wide logger.

    Args:
        level: Logging level (default ``logging.INFO``).

    Returns:
        Configured :class:`logging.Logger` instance.
    """
    logger = logging.getLogger("bloodhound")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        formatter = logging.Formatter(
            "[%(asctime)s] %(levelname)-8s %(name)s — %(message)s",
            datefmt="%H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.setLevel(level)
    return logger


log = setup_logging()

# ---------------------------------------------------------------------------
# Detection thresholds
# ---------------------------------------------------------------------------


@dataclass
class BeaconingConfig:
    """Tunable parameters for C2 beaconing detection.

    Attributes:
        cv_threshold: Maximum coefficient of variation to flag as
            beaconing.  Lower CV = more regular = more suspicious.
        min_connections: Minimum number of connections before a flow
            is evaluated for beaconing behaviour.
        min_interval_sec: Ignore inter-arrival times shorter than this
            (filters out burst retransmissions).
    """

    cv_threshold: float = 0.15
    min_connections: int = 8
    min_interval_sec: float = 0.5


@dataclass
class DNSTunnelConfig:
    """Tunable parameters for DNS tunneling detection.

    Attributes:
        entropy_threshold: Shannon entropy above which a subdomain
            label is considered suspiciously random.  Normal domains
            average 2.5–3.2 bits; tunneling tools push above 3.8.
        length_threshold: Subdomain length (characters) above which
            a query is flagged regardless of entropy.
        min_suspicious_queries: Minimum suspicious queries under a
            base domain before a finding is raised.
    """

    entropy_threshold: float = 3.8
    length_threshold: int = 50
    min_suspicious_queries: int = 3


@dataclass
class NTLMConfig:
    """Parameters for NTLM hash extraction.

    Attributes:
        max_raw_hex_bytes: Maximum raw hex bytes to store per finding.
    """

    max_raw_hex_bytes: int = 128


@dataclass
class CredentialConfig:
    """Parameters for cleartext credential detection.

    Attributes:
        http_ports: TCP ports scanned for HTTP-based credentials.
        min_value_length: Minimum length for an extracted form value
            to be considered a credential (filters noise).
    """

    http_ports: Tuple[int, ...] = (80, 8080, 8000, 8888)
    min_value_length: int = 3


@dataclass
class ExfilConfig:
    """Parameters for data exfiltration profiling.

    Attributes:
        bytes_threshold: Minimum outbound bytes to flag a flow.
        ratio_threshold: Minimum out/in byte ratio.
        outlier_multiplier: Flag flows whose outbound bytes exceed
            the 75th-percentile × this multiplier.
    """

    bytes_threshold: int = 1_000_000
    ratio_threshold: float = 5.0
    outlier_multiplier: float = 3.0


@dataclass
class DetectionConfig:
    """Aggregate container for all detection parameters.

    Instantiate with defaults or override individual sections::

        cfg = DetectionConfig()
        cfg.beaconing.cv_threshold = 0.10
    """

    beaconing: BeaconingConfig = field(default_factory=BeaconingConfig)
    dns_tunnel: DNSTunnelConfig = field(default_factory=DNSTunnelConfig)
    ntlm: NTLMConfig = field(default_factory=NTLMConfig)
    credentials: CredentialConfig = field(default_factory=CredentialConfig)
    exfil: ExfilConfig = field(default_factory=ExfilConfig)


# ---------------------------------------------------------------------------
# GUI colour palette — Tactical Dark Theme
# ---------------------------------------------------------------------------


class Theme:
    """Colour constants for the tactical dark GUI.

    All values are CSS hex strings suitable for CustomTkinter.
    """

    # Backgrounds
    BG_DARK: str = "#0a0e14"
    BG_PANEL: str = "#0f1319"
    BG_CARD: str = "#141a22"
    BG_INPUT: str = "#1a2230"
    BG_HOVER: str = "#1e2a3a"

    # Borders
    BORDER: str = "#1e2a3a"
    BORDER_LIGHT: str = "#2a3a4e"

    # Text
    TEXT_PRIMARY: str = "#c8d6e5"
    TEXT_SECONDARY: str = "#6b7d93"
    TEXT_DIM: str = "#3d4f63"
    TEXT_BRIGHT: str = "#e8f0f8"

    # Severity
    RED_CRIT: str = "#ff3b5c"
    RED_DIM: str = "#4a1525"
    ORANGE_HIGH: str = "#ff8c42"
    ORANGE_DIM: str = "#3a2a15"
    YELLOW_MED: str = "#ffd23f"
    YELLOW_DIM: str = "#3a3315"
    GREEN_LOW: str = "#3cdc96"
    GREEN_DIM: str = "#153a28"

    # Accent colours
    BLUE_INFO: str = "#4da6ff"
    BLUE_DIM: str = "#152a4a"
    PURPLE_HASH: str = "#b57aff"
    PURPLE_DIM: str = "#251545"
    CYAN_DNS: str = "#00e5c7"
    CYAN_DIM: str = "#0a3530"

    # UI accent
    ACCENT: str = "#ff3b5c"
    ACCENT_HOVER: str = "#ff5577"

    @staticmethod
    def severity_color(severity: str) -> str:
        """Return the hex colour for a severity label.

        Args:
            severity: One of ``CRITICAL``, ``HIGH``, ``MEDIUM``, ``LOW``.

        Returns:
            Hex colour string.
        """
        return {
            "CRITICAL": Theme.RED_CRIT,
            "HIGH": Theme.ORANGE_HIGH,
            "MEDIUM": Theme.YELLOW_MED,
            "LOW": Theme.GREEN_LOW,
        }.get(severity, Theme.TEXT_DIM)
