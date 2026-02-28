"""
Unit tests for PCAP Bloodhound detection engines.

Run with:  python -m pytest tests/ -v
"""

from __future__ import annotations

import math
import struct
import unittest
from typing import Any, Dict, List

from bloodhound.config import (
    BeaconingConfig,
    CredentialConfig,
    DNSTunnelConfig,
    ExfilConfig,
    NTLMConfig,
)
from bloodhound.detectors.beaconing import detect_beaconing
from bloodhound.detectors.credentials import extract_cleartext_creds
from bloodhound.detectors.dns_tunnel import detect_dns_tunneling
from bloodhound.detectors.exfiltration import detect_data_exfil
from bloodhound.detectors.ntlm import extract_ntlm_hashes


# ==================================================================
# Beaconing tests
# ==================================================================


class TestBeaconingDetection(unittest.TestCase):
    """Tests for C2 beaconing detection."""

    def test_regular_intervals_flagged(self) -> None:
        """Connections at exactly 60s intervals should be CRITICAL."""
        key = ("10.0.0.1", "185.0.0.1", 443)
        timestamps = [1000.0 + i * 60 for i in range(20)]
        flows = {key: timestamps}

        results = detect_beaconing(flows)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "CRITICAL")
        self.assertLess(results[0]["cv"], 0.01)

    def test_irregular_traffic_ignored(self) -> None:
        """Random intervals should not trigger beaconing."""
        import random
        random.seed(42)
        key = ("10.0.0.1", "142.250.0.1", 80)
        timestamps = sorted(random.uniform(0, 10000) for _ in range(30))
        flows = {key: timestamps}

        results = detect_beaconing(flows)
        self.assertEqual(len(results), 0)

    def test_too_few_connections_ignored(self) -> None:
        """Flows with fewer than min_connections should be skipped."""
        key = ("10.0.0.1", "1.2.3.4", 443)
        timestamps = [1000.0, 1060.0, 1120.0]
        flows = {key: timestamps}

        config = BeaconingConfig(min_connections=8)
        results = detect_beaconing(flows, config)
        self.assertEqual(len(results), 0)

    def test_jittered_beacon_detected(self) -> None:
        """Beacon with 5% jitter should still be HIGH or MEDIUM."""
        import random
        random.seed(123)
        key = ("10.0.0.1", "91.0.0.1", 8080)
        base_interval = 30.0
        t = 0.0
        timestamps = []
        for _ in range(40):
            timestamps.append(t)
            t += base_interval * (1 + random.uniform(-0.05, 0.05))
        flows = {key: timestamps}

        results = detect_beaconing(flows)
        self.assertGreaterEqual(len(results), 1)
        self.assertIn(results[0]["severity"], ("CRITICAL", "HIGH", "MEDIUM"))


# ==================================================================
# DNS Tunneling tests
# ==================================================================


class TestDNSTunnelingDetection(unittest.TestCase):
    """Tests for DNS tunneling detection."""

    def _make_query(
        self, subdomain: str, domain: str, qtype: str = "A",
    ) -> Dict[str, Any]:
        return {
            "qname": f"{subdomain}.{domain}.",
            "qtype": qtype,
            "src": "10.0.0.1",
            "dst": "10.0.0.2",
            "timestamp": 1000.0,
        }

    def test_high_entropy_subdomains_flagged(self) -> None:
        """Base32-like subdomains should trigger findings."""
        queries = []
        for i in range(20):
            sub = f"a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5{i:02d}"
            queries.append(self._make_query(sub, "evil.com", "TXT"))

        results = detect_dns_tunneling(queries)
        self.assertGreaterEqual(len(results), 1)
        self.assertEqual(results[0]["domain"], "evil.com")

    def test_normal_dns_ignored(self) -> None:
        """Standard domain lookups should not trigger."""
        queries = [
            self._make_query("www", "google.com"),
            self._make_query("mail", "google.com"),
            self._make_query("api", "github.com"),
        ]
        results = detect_dns_tunneling(queries)
        self.assertEqual(len(results), 0)

    def test_long_subdomains_flagged(self) -> None:
        """Subdomains exceeding length threshold should trigger."""
        queries = []
        for _ in range(5):
            sub = "a" * 55  # > 50 char threshold
            queries.append(self._make_query(sub, "tunnel.net", "CNAME"))

        results = detect_dns_tunneling(queries)
        self.assertGreaterEqual(len(results), 1)

    def test_txt_queries_increase_severity(self) -> None:
        """Heavy TXT query usage should raise severity."""
        queries = []
        for i in range(25):
            sub = f"x8f3k2m9p4q7w1r6y0z5n{i:03d}abcdefghijklmnop"
            queries.append(self._make_query(sub, "data.io", "TXT"))

        results = detect_dns_tunneling(queries)
        self.assertGreaterEqual(len(results), 1)
        self.assertIn(results[0]["severity"], ("CRITICAL", "HIGH"))


# ==================================================================
# NTLM tests
# ==================================================================


class TestNTLMExtraction(unittest.TestCase):
    """Tests for NTLM hash extraction."""

    @staticmethod
    def _make_ntlmssp_type1() -> bytes:
        """Build a minimal Type 1 Negotiate message."""
        return (
            b"NTLMSSP\x00"
            + struct.pack("<I", 1)
            + struct.pack("<I", 0x00088207)
            + b"\x00" * 16
        )

    @staticmethod
    def _make_ntlmssp_type2(challenge: bytes = b"\xaa" * 8) -> bytes:
        """Build a minimal Type 2 Challenge message."""
        sig = b"NTLMSSP\x00"
        msg_type = struct.pack("<I", 2)
        target = "TESTDOM".encode("utf-16-le")
        offset = 56
        hdr = (
            sig + msg_type
            + struct.pack("<HHI", len(target), len(target), offset)
            + struct.pack("<I", 0x00828233)
            + challenge + b"\x00" * 8
            + struct.pack("<HHI", 0, 0, 0)
        )
        pad = b"\x00" * (offset - len(hdr))
        return hdr + pad + target

    @staticmethod
    def _make_ntlmssp_type3(domain: str, username: str) -> bytes:
        """Build a minimal Type 3 Authenticate message."""
        sig = b"NTLMSSP\x00"
        msg_type = struct.pack("<I", 3)
        dom_b = domain.encode("utf-16-le")
        usr_b = username.encode("utf-16-le")
        ws_b = b"W\x00S\x001\x00"
        lm = b"\x00" * 24
        nt = b"\x00" * 68
        base = 88
        lo = base
        no = lo + len(lm)
        do = no + len(nt)
        uo = do + len(dom_b)
        wo = uo + len(usr_b)
        hdr = (
            sig + msg_type
            + struct.pack("<HHI", len(lm), len(lm), lo)
            + struct.pack("<HHI", len(nt), len(nt), no)
            + struct.pack("<HHI", len(dom_b), len(dom_b), do)
            + struct.pack("<HHI", len(usr_b), len(usr_b), uo)
            + struct.pack("<HHI", len(ws_b), len(ws_b), wo)
            + struct.pack("<HHI", 0, 0, 0)
            + struct.pack("<I", 0x00088233)
        )
        hdr += b"\x00" * (base - len(hdr))
        return hdr + lm + nt + dom_b + usr_b + ws_b

    def test_type1_detected(self) -> None:
        """Type 1 Negotiate messages should produce MEDIUM findings."""
        payload = b"\xffSMB" + b"\x00" * 28 + self._make_ntlmssp_type1()
        packets = [
            {"src": "10.0.0.1", "dst": "10.0.0.10",
             "sport": 49152, "dport": 445,
             "payload": payload, "timestamp": "2024-01-01T00:00:00"}
        ]
        results = extract_ntlm_hashes(packets)
        types = [r["type"] for r in results]
        self.assertIn("NTLM_NEGOTIATE", types)

    def test_type2_challenge_extracted(self) -> None:
        """Type 2 messages should expose the server challenge hex."""
        challenge = b"\x11\x22\x33\x44\x55\x66\x77\x88"
        payload = self._make_ntlmssp_type2(challenge)
        packets = [
            {"src": "10.0.0.10", "dst": "10.0.0.1",
             "sport": 445, "dport": 49152,
             "payload": payload, "timestamp": "2024-01-01T00:00:00"}
        ]
        results = extract_ntlm_hashes(packets)
        challenges = [r for r in results if r["type"] == "NTLM_CHALLENGE"]
        self.assertEqual(len(challenges), 1)
        self.assertEqual(challenges[0]["challenge"], challenge.hex())

    def test_type3_username_extracted(self) -> None:
        """Type 3 messages should extract domain and username."""
        payload = self._make_ntlmssp_type3("CORPDOMAIN", "jsmith")
        packets = [
            {"src": "10.0.0.1", "dst": "10.0.0.10",
             "sport": 49152, "dport": 445,
             "payload": payload, "timestamp": "2024-01-01T00:00:00"}
        ]
        results = extract_ntlm_hashes(packets)
        auths = [r for r in results if r["type"] == "NTLM_AUTH"]
        self.assertEqual(len(auths), 1)
        self.assertEqual(auths[0]["username"], "jsmith")
        self.assertEqual(auths[0]["domain"], "CORPDOMAIN")
        self.assertEqual(auths[0]["severity"], "CRITICAL")


# ==================================================================
# Cleartext credential tests
# ==================================================================


class TestCleartextCredentials(unittest.TestCase):
    """Tests for cleartext credential detection."""

    def test_http_basic_auth_decoded(self) -> None:
        """HTTP Basic Auth should be decoded and flagged."""
        import base64
        b64 = base64.b64encode(b"admin:P@ssw0rd!").decode()
        payload = (
            f"GET /admin HTTP/1.1\r\n"
            f"Host: internal.corp.local\r\n"
            f"Authorization: Basic {b64}\r\n\r\n"
        ).encode()
        packets = [
            {"src": "10.0.0.1", "dst": "10.0.0.50",
             "sport": 49152, "dport": 80,
             "payload": payload, "timestamp": "2024-01-01T00:00:00"}
        ]
        results = extract_cleartext_creds(packets)
        basic = [r for r in results if r["type"] == "HTTP_BASIC_AUTH"]
        self.assertEqual(len(basic), 1)
        self.assertEqual(basic[0]["username"], "admin")
        self.assertEqual(basic[0]["password"], "P@ssw0rd!")

    def test_ftp_user_pass_detected(self) -> None:
        """FTP USER and PASS commands should be extracted."""
        packets = [
            {"src": "10.0.0.1", "dst": "10.0.0.22",
             "sport": 49153, "dport": 21,
             "payload": b"USER ftpadmin\r\n",
             "timestamp": "2024-01-01T00:00:01"},
            {"src": "10.0.0.1", "dst": "10.0.0.22",
             "sport": 49153, "dport": 21,
             "payload": b"PASS Secret123!\r\n",
             "timestamp": "2024-01-01T00:00:02"},
        ]
        results = extract_cleartext_creds(packets)
        types = [r["type"] for r in results]
        self.assertIn("FTP_USER", types)
        self.assertIn("FTP_PASS", types)

    def test_http_form_post_detected(self) -> None:
        """URL-encoded form fields should be detected."""
        body = b"username=admin&password=letmein"
        payload = (
            b"POST /login HTTP/1.1\r\n"
            b"Host: portal.corp.local\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
            + body
        )
        packets = [
            {"src": "10.0.0.1", "dst": "10.0.0.50",
             "sport": 49154, "dport": 80,
             "payload": payload, "timestamp": "2024-01-01T00:00:00"}
        ]
        results = extract_cleartext_creds(packets)
        form_creds = [r for r in results if r["type"] == "HTTP_FORM_CRED"]
        self.assertGreaterEqual(len(form_creds), 1)

    def test_smtp_auth_detected(self) -> None:
        """SMTP AUTH LOGIN should be flagged."""
        packets = [
            {"src": "10.0.0.1", "dst": "10.0.0.40",
             "sport": 49155, "dport": 25,
             "payload": b"AUTH LOGIN\r\n",
             "timestamp": "2024-01-01T00:00:00"}
        ]
        results = extract_cleartext_creds(packets)
        smtp = [r for r in results if r["type"] == "SMTP_AUTH"]
        self.assertEqual(len(smtp), 1)


# ==================================================================
# Data exfiltration tests
# ==================================================================


class TestDataExfiltration(unittest.TestCase):
    """Tests for data exfiltration profiling."""

    def test_large_asymmetric_flow_flagged(self) -> None:
        """6MB outbound with tiny inbound should trigger."""
        key = ("10.0.0.1", "91.0.0.1", 443)
        flow_volumes = {
            key: {
                "bytes_out": 6_000_000,
                "bytes_in": 10_000,
                "packets_out": 4200,
                "duration": 60,
                "first_seen": "2024-01-01T00:00:00",
                "last_seen": "2024-01-01T00:01:00",
            }
        }
        results = detect_data_exfil(flow_volumes)
        self.assertGreaterEqual(len(results), 1)
        self.assertIn(results[0]["severity"], ("CRITICAL", "HIGH"))

    def test_symmetric_flow_ignored(self) -> None:
        """Balanced traffic (e.g. video call) should not trigger."""
        key = ("10.0.0.1", "142.250.0.1", 443)
        flow_volumes = {
            key: {
                "bytes_out": 2_000_000,
                "bytes_in": 1_800_000,
                "packets_out": 1500,
                "duration": 300,
                "first_seen": "2024-01-01T00:00:00",
                "last_seen": "2024-01-01T00:05:00",
            }
        }
        results = detect_data_exfil(flow_volumes)
        self.assertEqual(len(results), 0)

    def test_small_flow_ignored(self) -> None:
        """Flows under the byte threshold should be skipped."""
        key = ("10.0.0.1", "1.2.3.4", 443)
        flow_volumes = {
            key: {
                "bytes_out": 500_000,
                "bytes_in": 1000,
                "packets_out": 350,
                "duration": 10,
                "first_seen": "2024-01-01T00:00:00",
                "last_seen": "2024-01-01T00:00:10",
            }
        }
        results = detect_data_exfil(flow_volumes)
        self.assertEqual(len(results), 0)


if __name__ == "__main__":
    unittest.main()
