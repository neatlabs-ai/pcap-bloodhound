"""
PCAP Bloodhound — Passive Network Threat Hunter.

Surfaces what Wireshark buries: beaconing patterns, DNS tunneling,
NTLM hashes, cleartext credentials, and data exfiltration signatures.

Copyright 2024-2026 Security 360, LLC DBA NEATLABS™.
Licensed under the Apache License 2.0.
"""

from bloodhound.config import __version__

__all__ = ["__version__"]
