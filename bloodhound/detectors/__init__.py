"""
Detection engines for PCAP Bloodhound.

Each module exposes a single public function that accepts pre-processed
flow data and returns a list of typed finding dictionaries.

Modules
-------
beaconing
    C2 beaconing detection via coefficient-of-variation analysis.
dns_tunnel
    DNS tunneling detection via Shannon entropy scoring.
ntlm
    NTLM hash extraction from NTLMSSP authentication exchanges.
credentials
    Cleartext credential detection across HTTP, FTP, SMTP.
exfiltration
    Data exfiltration profiling via flow volume asymmetry.
"""

from bloodhound.detectors.beaconing import detect_beaconing
from bloodhound.detectors.dns_tunnel import detect_dns_tunneling
from bloodhound.detectors.ntlm import extract_ntlm_hashes
from bloodhound.detectors.credentials import extract_cleartext_creds
from bloodhound.detectors.exfiltration import detect_data_exfil

__all__ = [
    "detect_beaconing",
    "detect_dns_tunneling",
    "extract_ntlm_hashes",
    "extract_cleartext_creds",
    "detect_data_exfil",
]
