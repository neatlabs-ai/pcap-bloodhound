"""
NTLM Hash Extraction Engine.

Parses raw TCP payloads for the ``NTLMSSP\\x00`` signature and
extracts authentication data from the three NTLMSSP message types:

*  **Type 1 (Negotiate)** — client initiates authentication.
*  **Type 2 (Challenge)** — server responds with an 8-byte challenge.
*  **Type 3 (Authenticate)** — client sends domain, username, and
   NTLMv1/v2 response hash.

Type 3 messages are the most critical finding: they contain hashes
that can be cracked offline with tools like Hashcat or John the
Ripper.  These appear on the wire during SMB authentication, HTTP
NTLM proxy auth, LDAP binds, and MSSQL logins.
"""

from __future__ import annotations

import logging
import struct
from typing import Any, Dict, List

from bloodhound.config import NTLMConfig

log = logging.getLogger("bloodhound.detectors.ntlm")

NTLMSSP_SIGNATURE = b"NTLMSSP\x00"


def _safe_unpack(fmt: str, data: bytes, offset: int) -> tuple | None:
    """Unpack struct data with bounds checking.

    Args:
        fmt: ``struct`` format string.
        data: Raw bytes buffer.
        offset: Byte offset into *data*.

    Returns:
        Unpacked tuple, or *None* if the buffer is too short.
    """
    size = struct.calcsize(fmt)
    if offset + size > len(data):
        return None
    return struct.unpack(fmt, data[offset : offset + size])


def extract_ntlm_hashes(
    packets_data: List[Dict[str, Any]],
    config: NTLMConfig | None = None,
) -> List[Dict[str, Any]]:
    """Extract NTLMSSP authentication messages from TCP payloads.

    Args:
        packets_data: List of packet dicts with keys:
            ``src`` (str), ``dst`` (str), ``sport`` (int),
            ``dport`` (int), ``payload`` (bytes),
            ``timestamp`` (str ISO format).
        config: Extraction parameters.  Uses defaults if *None*.

    Returns:
        List of finding dicts.  Each contains:

        * ``type`` — ``NTLM_NEGOTIATE``, ``NTLM_CHALLENGE``, or
          ``NTLM_AUTH``
        * ``src``, ``dst``, ``src_port``, ``dst_port``
        * ``severity`` — ``MEDIUM`` / ``HIGH`` / ``CRITICAL``
        * ``detail`` — human-readable summary
        * ``raw_hex`` — hex dump of the NTLMSSP message header
        * (Type 2) ``challenge`` — server challenge hex
        * (Type 3) ``username``, ``domain`` — extracted credentials
    """
    if config is None:
        config = NTLMConfig()

    findings: List[Dict[str, Any]] = []

    for pkt in packets_data:
        payload = pkt.get("payload", b"")
        if NTLMSSP_SIGNATURE not in payload:
            continue

        offset = payload.find(NTLMSSP_SIGNATURE)
        if offset + 12 > len(payload):
            continue

        result = _safe_unpack("<I", payload, offset + 8)
        if result is None:
            continue
        msg_type = result[0]

        base_info = {
            "src": pkt["src"],
            "dst": pkt["dst"],
            "src_port": pkt.get("sport", 0),
            "dst_port": pkt.get("dport", 0),
            "timestamp": pkt.get("timestamp", ""),
        }

        if msg_type == 1:
            findings.append(
                {
                    **base_info,
                    "type": "NTLM_NEGOTIATE",
                    "severity": "MEDIUM",
                    "detail": "NTLMSSP Negotiate — authentication initiated",
                    "raw_hex": payload[offset : offset + 64].hex(),
                }
            )

        elif msg_type == 2:
            _parse_challenge(payload, offset, base_info, config, findings)

        elif msg_type == 3:
            _parse_authenticate(payload, offset, base_info, config, findings)

    return findings


def _parse_challenge(
    payload: bytes,
    offset: int,
    base_info: Dict[str, Any],
    config: NTLMConfig,
    findings: List[Dict[str, Any]],
) -> None:
    """Parse an NTLMSSP Type 2 (Challenge) message."""
    if offset + 32 > len(payload):
        return

    challenge_hex = payload[offset + 24 : offset + 32].hex()
    max_hex = config.max_raw_hex_bytes

    findings.append(
        {
            **base_info,
            "type": "NTLM_CHALLENGE",
            "severity": "HIGH",
            "detail": f"Server Challenge: {challenge_hex}",
            "challenge": challenge_hex,
            "raw_hex": payload[offset : offset + min(80, max_hex)].hex(),
        }
    )

    log.info(
        "NTLM Challenge: %s → %s  challenge=%s",
        base_info["src"],
        base_info["dst"],
        challenge_hex,
    )


def _parse_authenticate(
    payload: bytes,
    offset: int,
    base_info: Dict[str, Any],
    config: NTLMConfig,
    findings: List[Dict[str, Any]],
) -> None:
    """Parse an NTLMSSP Type 3 (Authenticate) message."""
    detail_parts = ["NTLMSSP Authenticate — hash on the wire"]
    username = ""
    domain_name = ""

    try:
        # NT response field descriptor
        nt_len_r = _safe_unpack("<H", payload, offset + 20)
        nt_off_r = _safe_unpack("<I", payload, offset + 24)

        # Domain field descriptor
        dom_len_r = _safe_unpack("<H", payload, offset + 28)
        dom_off_r = _safe_unpack("<I", payload, offset + 32)

        # Username field descriptor
        usr_len_r = _safe_unpack("<H", payload, offset + 36)
        usr_off_r = _safe_unpack("<I", payload, offset + 40)

        if all(
            r is not None
            for r in [nt_len_r, nt_off_r, dom_len_r, dom_off_r, usr_len_r, usr_off_r]
        ):
            nt_len = nt_len_r[0]
            nt_off = nt_off_r[0]
            dom_len = dom_len_r[0]
            dom_off = dom_off_r[0]
            usr_len = usr_len_r[0]
            usr_off = usr_off_r[0]

            # Extract domain
            if dom_off + dom_len <= len(payload) - offset:
                domain_name = payload[
                    offset + dom_off : offset + dom_off + dom_len
                ].decode("utf-16-le", errors="ignore")

            # Extract username
            if usr_off + usr_len <= len(payload) - offset:
                username = payload[
                    offset + usr_off : offset + usr_off + usr_len
                ].decode("utf-16-le", errors="ignore")

            # Extract NT response hash
            nt_hash_hex = ""
            if nt_off + nt_len <= len(payload) - offset:
                nt_hash_hex = payload[
                    offset + nt_off : offset + nt_off + nt_len
                ].hex()

            if username:
                detail_parts.append(f"User: {domain_name}\\{username}")
            if nt_hash_hex:
                preview = nt_hash_hex[:64]
                detail_parts.append(
                    f"NTResponse ({nt_len}B): {preview}..."
                )

    except (struct.error, ValueError) as exc:
        log.debug("Failed to parse NTLM Type 3: %s", exc)

    max_hex = config.max_raw_hex_bytes
    raw_end = offset + min(max_hex, len(payload) - offset)

    findings.append(
        {
            **base_info,
            "type": "NTLM_AUTH",
            "severity": "CRITICAL",
            "detail": " | ".join(detail_parts),
            "username": username,
            "domain": domain_name,
            "raw_hex": payload[offset:raw_end].hex(),
        }
    )

    log.warning(
        "NTLM Auth hash captured: %s\\%s  src=%s → dst=%s",
        domain_name,
        username,
        base_info["src"],
        base_info["dst"],
    )
