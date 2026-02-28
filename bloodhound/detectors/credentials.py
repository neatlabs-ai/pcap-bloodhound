"""
Cleartext Credential Detection Engine.

Scans TCP payloads for authentication material transmitted without
encryption:

*  **HTTP Basic Auth** — ``Authorization: Basic <base64>`` headers,
   decoded and split into username:password.
*  **FTP USER / PASS** — plaintext commands on port 21.
*  **HTTP Form POST** — URL-encoded fields matching credential
   patterns (``username=``, ``password=``, etc.).
*  **SMTP AUTH LOGIN / PLAIN** — mail relay authentication.

Findings include masked values in the ``detail`` field for safe
on-screen display, with full values available in the JSON export
for incident response.
"""

from __future__ import annotations

import base64
import logging
import re
from typing import Any, Dict, List

from bloodhound.config import CredentialConfig

log = logging.getLogger("bloodhound.detectors.credentials")

# Pre-compiled patterns
_BASIC_AUTH_RE = re.compile(
    rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", re.IGNORECASE
)
_HTTP_FORM_RE = re.compile(
    rb"(username|user|login|email|password|passwd|pwd|pass)"
    rb"\s*[:=]\s*([^\s&\r\n]+)",
    re.IGNORECASE,
)
_FTP_USER_RE = re.compile(rb"^USER\s+(.+)", re.MULTILINE | re.IGNORECASE)
_FTP_PASS_RE = re.compile(rb"^PASS\s+(.+)", re.MULTILINE | re.IGNORECASE)
_SMTP_AUTH_RE = re.compile(
    rb"^AUTH\s+(LOGIN|PLAIN)\s*(.*)", re.MULTILINE | re.IGNORECASE
)


def _mask(value: str) -> str:
    """Mask a credential value for safe display.

    Shows the first two and last character with asterisks between::

        >>> _mask("P@ssw0rd!")
        'P@*****!'

    Args:
        value: Raw credential string.

    Returns:
        Masked string.
    """
    if len(value) <= 3:
        return "***"
    return value[:2] + "*" * min(len(value) - 3, 8) + value[-1]


def _extract_url(payload: bytes) -> str:
    """Extract the request URL from an HTTP payload.

    Combines the ``Host`` header with the request path to form a
    pseudo-URL (without scheme).

    Args:
        payload: Raw HTTP request bytes.

    Returns:
        URL string, or empty string if extraction fails.
    """
    try:
        first_line = payload.split(b"\r\n")[0].decode(
            "utf-8", errors="ignore"
        )
        parts = first_line.split(" ")
        if len(parts) >= 2:
            host_match = re.search(
                rb"Host:\s*([^\r\n]+)", payload, re.IGNORECASE
            )
            host = (
                host_match.group(1).decode("utf-8", errors="ignore")
                if host_match
                else "?"
            )
            return f"{host}{parts[1]}"
    except (IndexError, UnicodeDecodeError):
        pass
    return ""


def extract_cleartext_creds(
    packets_data: List[Dict[str, Any]],
    config: CredentialConfig | None = None,
) -> List[Dict[str, Any]]:
    """Scan TCP payloads for cleartext authentication material.

    Args:
        packets_data: List of packet dicts with keys:
            ``src``, ``dst``, ``sport``, ``dport``,
            ``payload`` (bytes), ``timestamp`` (str).
        config: Detection parameters.  Uses defaults if *None*.

    Returns:
        List of finding dicts.  Each contains:

        * ``type`` — ``HTTP_BASIC_AUTH``, ``HTTP_FORM_CRED``,
          ``FTP_USER``, ``FTP_PASS``, or ``SMTP_AUTH``
        * ``detail`` — masked summary for display
        * ``severity`` — ``CRITICAL`` or ``HIGH``
        * Full credential values (``username``, ``password``,
          ``value``) for JSON export
    """
    if config is None:
        config = CredentialConfig()

    findings: List[Dict[str, Any]] = []

    for pkt in packets_data:
        payload = pkt.get("payload", b"")
        if len(payload) < 8:
            continue

        dport = pkt.get("dport", 0)
        sport = pkt.get("sport", 0)
        base = {
            "src": pkt["src"],
            "dst": pkt["dst"],
            "dst_port": dport,
            "timestamp": pkt.get("timestamp", ""),
        }

        # --- HTTP Basic Auth ---
        _check_basic_auth(payload, base, findings)

        # --- HTTP Form POST ---
        if dport in config.http_ports or b"POST " in payload[:5]:
            _check_form_creds(payload, base, config, findings)

        # --- FTP credentials ---
        if dport == 21 or sport == 21:
            _check_ftp_creds(payload, base, findings)

        # --- SMTP AUTH ---
        _check_smtp_auth(payload, base, findings)

    return findings


def _check_basic_auth(
    payload: bytes,
    base: Dict[str, Any],
    findings: List[Dict[str, Any]],
) -> None:
    """Detect and decode HTTP Basic Authentication headers."""
    match = _BASIC_AUTH_RE.search(payload)
    if not match:
        return

    try:
        decoded = base64.b64decode(match.group(1)).decode(
            "utf-8", errors="replace"
        )
    except Exception:
        return

    if ":" not in decoded:
        return

    user, passwd = decoded.split(":", 1)
    findings.append(
        {
            **base,
            "type": "HTTP_BASIC_AUTH",
            "severity": "CRITICAL",
            "username": user,
            "password": passwd,
            "detail": f"HTTP Basic Auth → {user}:{_mask(passwd)}",
            "url": _extract_url(payload),
        }
    )
    log.warning(
        "HTTP Basic Auth: %s → %s  user=%s",
        base["src"],
        base["dst"],
        user,
    )


def _check_form_creds(
    payload: bytes,
    base: Dict[str, Any],
    config: CredentialConfig,
    findings: List[Dict[str, Any]],
) -> None:
    """Detect credential-like fields in HTTP form submissions."""
    for match in _HTTP_FORM_RE.finditer(payload):
        field_name = match.group(1).decode("utf-8", errors="ignore").lower()
        value = match.group(2).decode("utf-8", errors="ignore")
        if len(value) < config.min_value_length:
            continue
        findings.append(
            {
                **base,
                "type": "HTTP_FORM_CRED",
                "severity": "HIGH",
                "detail": f"HTTP Form: {field_name}={_mask(value)}",
                "field": field_name,
                "value": value,
                "url": _extract_url(payload),
            }
        )


def _check_ftp_creds(
    payload: bytes,
    base: Dict[str, Any],
    findings: List[Dict[str, Any]],
) -> None:
    """Detect FTP USER and PASS commands."""
    for regex, cred_type in [
        (_FTP_USER_RE, "FTP_USER"),
        (_FTP_PASS_RE, "FTP_PASS"),
    ]:
        match = regex.search(payload)
        if not match:
            continue
        value = match.group(1).decode("utf-8", errors="ignore").strip()
        masked = _mask(value) if "PASS" in cred_type else value
        findings.append(
            {
                **base,
                "type": cred_type,
                "severity": "CRITICAL",
                "detail": f"{cred_type}: {masked}",
                "value": value,
            }
        )
        log.warning("FTP credential: %s  type=%s", base["src"], cred_type)


def _check_smtp_auth(
    payload: bytes,
    base: Dict[str, Any],
    findings: List[Dict[str, Any]],
) -> None:
    """Detect SMTP AUTH LOGIN or PLAIN commands."""
    match = _SMTP_AUTH_RE.search(payload)
    if not match:
        return
    auth_type = match.group(1).decode("utf-8", errors="ignore")
    findings.append(
        {
            **base,
            "type": "SMTP_AUTH",
            "severity": "CRITICAL",
            "detail": f"SMTP AUTH {auth_type} detected",
        }
    )
    log.warning("SMTP AUTH: %s → %s  method=%s", base["src"], base["dst"], auth_type)
