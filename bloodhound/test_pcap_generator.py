#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║  PCAP BLOODHOUND — Test Capture Generator                           ║
║  Generates a synthetic PCAP that triggers all 5 detection modules   ║
║  Security 360, LLC DBA NEATLABS™                                    ║
╚══════════════════════════════════════════════════════════════════════╝

Creates realistic-looking malicious traffic patterns:
  1. C2 Beaconing     — regular-interval callbacks to C2 server
  2. DNS Tunneling    — high-entropy subdomain queries with TXT records
  3. NTLM Hashes      — NTLMSSP Negotiate/Challenge/Authenticate exchange
  4. Cleartext Creds   — HTTP Basic Auth + FTP login + HTTP form POST
  5. Data Exfiltration — large asymmetric outbound transfer

Usage:
  python generate_test_pcap.py                    # → test_capture.pcap
  python generate_test_pcap.py my_output.pcap     # → my_output.pcap
"""

import os
import sys
import struct
import random
import string
import base64
import time

try:
    from scapy.all import (
        Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw,
        wrpcap, RandMAC, conf as scapy_conf
    )
    scapy_conf.verb = 0
except ImportError:
    print("[!] scapy is required:  pip install scapy")
    sys.exit(1)


# ═══════════════════════════════════════════════════════════════════════════
# Network topology for the simulation
# ═══════════════════════════════════════════════════════════════════════════
VICTIM_IP       = "10.10.50.25"
VICTIM_MAC      = "aa:bb:cc:dd:ee:01"
GW_IP           = "10.10.50.1"
GW_MAC          = "aa:bb:cc:dd:ee:ff"

C2_SERVER_IP    = "185.141.27.99"       # "Cobalt Strike" C2
DNS_TUNNEL_IP   = "10.10.50.2"          # Internal DNS resolver
DNS_TUNNEL_NS   = "93.184.216.40"       # Authoritative NS for tunnel domain

DC_IP           = "10.10.50.10"         # Domain controller (NTLM target)
WEB_SERVER_IP   = "203.0.113.50"        # HTTP server with Basic Auth
FTP_SERVER_IP   = "198.51.100.22"       # FTP server
EXFIL_IP        = "91.234.56.78"        # Data exfil destination

INTERNAL_IPS    = ["10.10.50.30", "10.10.50.31", "10.10.50.40", "10.10.50.100"]
LEGIT_DNS       = ["google.com", "microsoft.com", "github.com", "amazonaws.com",
                   "cloudflare.com", "office365.com", "windows.net"]

BASE_TIME       = 1706745600.0  # 2024-02-01 00:00:00 UTC


def _rand_payload(size):
    """Random bytes payload."""
    return bytes(random.getrandbits(8) for _ in range(size))


def _high_entropy_label(length):
    """Generate a high-entropy subdomain label (base32-ish encoding)."""
    chars = string.ascii_lowercase + string.digits
    return "".join(random.choice(chars) for _ in range(length))


# ═══════════════════════════════════════════════════════════════════════════
# 1. LEGITIMATE BACKGROUND TRAFFIC  (makes the capture realistic)
# ═══════════════════════════════════════════════════════════════════════════
def generate_background_traffic(packets, ts):
    """Normal-looking DNS + HTTP + internal traffic."""
    # --- Normal DNS queries ---
    for i in range(120):
        t = ts + random.uniform(0, 3500)
        src = random.choice([VICTIM_IP] + INTERNAL_IPS)
        domain = random.choice(LEGIT_DNS)
        pkt = (
            Ether(src=VICTIM_MAC, dst=GW_MAC) /
            IP(src=src, dst=DNS_TUNNEL_IP) /
            UDP(sport=random.randint(1024, 65535), dport=53) /
            DNS(rd=1, qd=DNSQR(qname=domain, qtype="A"))
        )
        packets.append((t, pkt))

        # DNS response
        resp = (
            Ether(src=GW_MAC, dst=VICTIM_MAC) /
            IP(src=DNS_TUNNEL_IP, dst=src) /
            UDP(sport=53, dport=pkt[UDP].sport) /
            DNS(id=pkt[DNS].id, qr=1, aa=1, qd=DNSQR(qname=domain, qtype="A"),
                an=DNSRR(rrname=domain, type="A", rdata="142.250.80.46", ttl=300))
        )
        packets.append((t + 0.02, resp))

    # --- Normal HTTP GET/200 exchanges ---
    for i in range(40):
        t = ts + random.uniform(0, 3500)
        src = random.choice([VICTIM_IP] + INTERNAL_IPS)
        sport = random.randint(49152, 65535)

        # SYN
        packets.append((t, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=src, dst=WEB_SERVER_IP) /
                         TCP(sport=sport, dport=80, flags="S", seq=1000)))
        # SYN-ACK
        packets.append((t + 0.03, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                         IP(src=WEB_SERVER_IP, dst=src) /
                         TCP(sport=80, dport=sport, flags="SA", seq=2000, ack=1001)))
        # ACK + GET
        http_get = f"GET /index.html HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n"
        packets.append((t + 0.06, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=src, dst=WEB_SERVER_IP) /
                         TCP(sport=sport, dport=80, flags="PA", seq=1001, ack=2001) /
                         Raw(load=http_get.encode())))
        # Response
        http_resp = f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 128\r\n\r\n<html><body>Normal page</body></html>" + "x" * 90
        packets.append((t + 0.12, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                         IP(src=WEB_SERVER_IP, dst=src) /
                         TCP(sport=80, dport=sport, flags="PA", seq=2001, ack=1001 + len(http_get)) /
                         Raw(load=http_resp.encode())))

    print(f"  [+] Background traffic: ~{120 + 40*4} packets")


# ═══════════════════════════════════════════════════════════════════════════
# 2. C2 BEACONING  — regular 60s ±2s interval callbacks
# ═══════════════════════════════════════════════════════════════════════════
def generate_c2_beaconing(packets, ts):
    """
    Simulates Cobalt Strike-style beaconing:
    - HTTPS (443) callback every ~60 seconds with very tight jitter
    - Small request out, small response back
    - 45+ connections over ~45 minutes
    """
    beacon_interval = 60.0
    jitter = 0.03  # 3% jitter → CV ≈ 0.03
    num_beacons = 50
    t = ts + 120  # starts 2 min into capture

    for i in range(num_beacons):
        actual_interval = beacon_interval * (1 + random.uniform(-jitter, jitter))
        sport = random.randint(49152, 65535)

        # SYN
        packets.append((t, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=VICTIM_IP, dst=C2_SERVER_IP) /
                         TCP(sport=sport, dport=443, flags="S", seq=1000 + i)))
        # SYN-ACK
        packets.append((t + 0.04, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                         IP(src=C2_SERVER_IP, dst=VICTIM_IP) /
                         TCP(sport=443, dport=sport, flags="SA", seq=5000 + i, ack=1001 + i)))
        # Beacon payload (small encrypted blob out)
        beacon_data = _rand_payload(random.randint(128, 256))
        packets.append((t + 0.08, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=VICTIM_IP, dst=C2_SERVER_IP) /
                         TCP(sport=sport, dport=443, flags="PA", seq=1001 + i, ack=5001 + i) /
                         Raw(load=beacon_data)))
        # C2 response (tasking)
        resp_data = _rand_payload(random.randint(64, 512))
        packets.append((t + 0.15, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                         IP(src=C2_SERVER_IP, dst=VICTIM_IP) /
                         TCP(sport=443, dport=sport, flags="PA",
                             seq=5001 + i, ack=1001 + i + len(beacon_data)) /
                         Raw(load=resp_data)))
        # FIN
        packets.append((t + 0.20, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=VICTIM_IP, dst=C2_SERVER_IP) /
                         TCP(sport=sport, dport=443, flags="FA",
                             seq=1001 + i + len(beacon_data), ack=5001 + i + len(resp_data))))

        t += actual_interval

    # === Second beacon — HTTP/8080 every ~30s (different C2 channel) ===
    t2 = ts + 200
    c2_ip2 = "45.77.65.211"
    for i in range(35):
        actual_interval = 30.0 * (1 + random.uniform(-0.04, 0.04))
        sport = random.randint(49152, 65535)

        packets.append((t2, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=VICTIM_IP, dst=c2_ip2) /
                         TCP(sport=sport, dport=8080, flags="S", seq=3000 + i)))
        packets.append((t2 + 0.05, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                         IP(src=c2_ip2, dst=VICTIM_IP) /
                         TCP(sport=8080, dport=sport, flags="SA", seq=7000 + i, ack=3001 + i)))

        checkin = f"GET /api/v1/check?id={random.randint(10000,99999)} HTTP/1.1\r\nHost: cdn-update.azureedge.net\r\nUser-Agent: Microsoft-CryptoAPI/10.0\r\n\r\n"
        packets.append((t2 + 0.09, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=VICTIM_IP, dst=c2_ip2) /
                         TCP(sport=sport, dport=8080, flags="PA", seq=3001 + i, ack=7001 + i) /
                         Raw(load=checkin.encode())))

        t2 += actual_interval

    print(f"  [+] C2 Beaconing: {num_beacons} beacons @ ~60s + 35 beacons @ ~30s")


# ═══════════════════════════════════════════════════════════════════════════
# 3. DNS TUNNELING — high-entropy subdomains via iodine/dnscat2 style
# ═══════════════════════════════════════════════════════════════════════════
def generate_dns_tunneling(packets, ts):
    """
    Simulates DNS tunneling (dnscat2/iodine style):
    - Long high-entropy subdomain labels under a base domain
    - Mix of A, TXT, CNAME, NULL query types
    - Rapid successive queries (data chunks)
    """
    tunnel_domain = "cdn-analytics.cloud-infra.net"
    num_queries = 80
    t = ts + 300

    query_types = ["TXT"] * 40 + ["CNAME"] * 15 + ["NULL"] * 10 + ["A"] * 15
    random.shuffle(query_types)

    for i in range(num_queries):
        # Generate a high-entropy subdomain (simulating encoded data chunks)
        label_len = random.randint(40, 63)
        subdomain = _high_entropy_label(label_len)

        # Some queries use multiple labels for more data
        if random.random() < 0.3:
            subdomain = f"{_high_entropy_label(30)}.{_high_entropy_label(30)}"

        full_domain = f"{subdomain}.{tunnel_domain}"
        qtype = query_types[i % len(query_types)]
        qtype_num = {"A": 1, "TXT": 16, "CNAME": 5, "NULL": 10}.get(qtype, 1)

        pkt = (
            Ether(src=VICTIM_MAC, dst=GW_MAC) /
            IP(src=VICTIM_IP, dst=DNS_TUNNEL_IP) /
            UDP(sport=random.randint(1024, 65535), dport=53) /
            DNS(rd=1, qd=DNSQR(qname=full_domain, qtype=qtype_num))
        )
        packets.append((t, pkt))

        # DNS response with TXT data (return channel)
        if qtype == "TXT":
            resp_data = _high_entropy_label(random.randint(100, 200))
            resp = (
                Ether(src=GW_MAC, dst=VICTIM_MAC) /
                IP(src=DNS_TUNNEL_IP, dst=VICTIM_IP) /
                UDP(sport=53, dport=pkt[UDP].sport) /
                DNS(id=pkt[DNS].id, qr=1, aa=1,
                    qd=DNSQR(qname=full_domain, qtype=qtype_num),
                    an=DNSRR(rrname=full_domain, type="TXT",
                             rdata=resp_data, ttl=0))
            )
            packets.append((t + 0.015, resp))
        else:
            resp = (
                Ether(src=GW_MAC, dst=VICTIM_MAC) /
                IP(src=DNS_TUNNEL_IP, dst=VICTIM_IP) /
                UDP(sport=53, dport=pkt[UDP].sport) /
                DNS(id=pkt[DNS].id, qr=1, aa=1,
                    qd=DNSQR(qname=full_domain, qtype=qtype_num),
                    an=DNSRR(rrname=full_domain, type="A",
                             rdata="127.0.0.1", ttl=0))
            )
            packets.append((t + 0.015, resp))

        t += random.uniform(0.5, 3.0)

    # === Second tunnel domain (more subtle, lower volume) ===
    tunnel2 = "static-assets.update-svc.io"
    t2 = ts + 600
    for i in range(25):
        sub = _high_entropy_label(random.randint(45, 60))
        full = f"{sub}.{tunnel2}"
        pkt = (
            Ether(src=VICTIM_MAC, dst=GW_MAC) /
            IP(src=VICTIM_IP, dst=DNS_TUNNEL_IP) /
            UDP(sport=random.randint(1024, 65535), dport=53) /
            DNS(rd=1, qd=DNSQR(qname=full, qtype=16))  # TXT
        )
        packets.append((t2, pkt))
        t2 += random.uniform(2, 8)

    print(f"  [+] DNS Tunneling: {num_queries} queries to {tunnel_domain} + 25 to {tunnel2}")


# ═══════════════════════════════════════════════════════════════════════════
# 4. NTLM HASHES — Full NTLMSSP exchange (Negotiate → Challenge → Auth)
# ═══════════════════════════════════════════════════════════════════════════
def generate_ntlm_exchange(packets, ts):
    """
    Simulates NTLMSSP authentication over SMB/HTTP:
    - Type 1: Negotiate
    - Type 2: Challenge (with server challenge bytes)
    - Type 3: Authenticate (with domain, username, NT response hash)
    """
    t = ts + 500

    def _build_ntlmssp_negotiate():
        """NTLMSSP Type 1 — Negotiate message."""
        sig = b"NTLMSSP\x00"
        msg_type = struct.pack("<I", 1)
        flags = struct.pack("<I", 0x00088207)  # typical negotiate flags
        domain_fields = struct.pack("<HHI", 0, 0, 0)  # empty
        workstation_fields = struct.pack("<HHI", 0, 0, 0)
        return sig + msg_type + flags + domain_fields + workstation_fields

    def _build_ntlmssp_challenge(challenge_bytes):
        """NTLMSSP Type 2 — Challenge message."""
        sig = b"NTLMSSP\x00"
        msg_type = struct.pack("<I", 2)
        target_name = "CORPDOMAIN".encode("utf-16-le")
        tn_len = len(target_name)
        tn_offset = 56
        target_fields = struct.pack("<HHI", tn_len, tn_len, tn_offset)
        flags = struct.pack("<I", 0x00828233)
        challenge = challenge_bytes
        reserved = b"\x00" * 8
        # target info fields (empty for simplicity)
        ti_fields = struct.pack("<HHI", 0, 0, 0)
        header = sig + msg_type + target_fields + flags + challenge + reserved + ti_fields
        # pad to offset then append target name
        padding = b"\x00" * (tn_offset - len(header))
        return header + padding + target_name

    def _build_ntlmssp_auth(domain, username, challenge):
        """NTLMSSP Type 3 — Authenticate message."""
        sig = b"NTLMSSP\x00"
        msg_type = struct.pack("<I", 3)

        domain_bytes = domain.encode("utf-16-le")
        user_bytes = username.encode("utf-16-le")
        workstation_bytes = "WORKSTATION1".encode("utf-16-le")

        # Fake LM and NT response hashes
        lm_response = _rand_payload(24)
        nt_response = _rand_payload(24 + 16 + 28 + random.randint(0, 64))  # NTLMv2 blob

        # Calculate offsets (after fixed header of 88 bytes)
        base_offset = 88
        lm_off = base_offset
        nt_off = lm_off + len(lm_response)
        dom_off = nt_off + len(nt_response)
        usr_off = dom_off + len(domain_bytes)
        ws_off = usr_off + len(user_bytes)

        # Field descriptors: Len, MaxLen, Offset
        lm_fields = struct.pack("<HHI", len(lm_response), len(lm_response), lm_off)
        nt_fields = struct.pack("<HHI", len(nt_response), len(nt_response), nt_off)
        dom_fields = struct.pack("<HHI", len(domain_bytes), len(domain_bytes), dom_off)
        usr_fields = struct.pack("<HHI", len(user_bytes), len(user_bytes), usr_off)
        ws_fields = struct.pack("<HHI", len(workstation_bytes), len(workstation_bytes), ws_off)
        enc_key_fields = struct.pack("<HHI", 0, 0, 0)  # empty
        flags = struct.pack("<I", 0x00088233)

        header = (sig + msg_type + lm_fields + nt_fields + dom_fields +
                  usr_fields + ws_fields + enc_key_fields + flags)
        # Pad header to base_offset
        header += b"\x00" * (base_offset - len(header))

        return header + lm_response + nt_response + domain_bytes + user_bytes + workstation_bytes

    # --- Generate multiple NTLM exchanges ---
    exchanges = [
        ("CORPDOMAIN", "jsmith", b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22"),
        ("CORPDOMAIN", "admin.svc", b"\x11\x22\x33\x44\x55\x66\x77\x88"),
        ("CORPDOMAIN", "backup_admin", b"\xde\xad\xbe\xef\xca\xfe\xba\xbe"),
    ]

    for domain, username, challenge_bytes in exchanges:
        sport = random.randint(49152, 65535)

        # TCP SYN/SYN-ACK/ACK (SMB port 445)
        packets.append((t, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=VICTIM_IP, dst=DC_IP) /
                         TCP(sport=sport, dport=445, flags="S", seq=10000)))
        packets.append((t + 0.01, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                         IP(src=DC_IP, dst=VICTIM_IP) /
                         TCP(sport=445, dport=sport, flags="SA", seq=20000, ack=10001)))
        packets.append((t + 0.02, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=VICTIM_IP, dst=DC_IP) /
                         TCP(sport=sport, dport=445, flags="A", seq=10001, ack=20001)))

        # Type 1: Negotiate
        negotiate = _build_ntlmssp_negotiate()
        smb_negotiate = b"\xffSMB" + b"\x00" * 28 + negotiate  # simplified SMB wrapper
        packets.append((t + 0.05, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=VICTIM_IP, dst=DC_IP) /
                         TCP(sport=sport, dport=445, flags="PA", seq=10001, ack=20001) /
                         Raw(load=smb_negotiate)))

        # Type 2: Challenge
        challenge_msg = _build_ntlmssp_challenge(challenge_bytes)
        smb_challenge = b"\xffSMB" + b"\x00" * 28 + challenge_msg
        packets.append((t + 0.08, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                         IP(src=DC_IP, dst=VICTIM_IP) /
                         TCP(sport=445, dport=sport, flags="PA", seq=20001, ack=10001 + len(smb_negotiate)) /
                         Raw(load=smb_challenge)))

        # Type 3: Authenticate (with hash!)
        auth_msg = _build_ntlmssp_auth(domain, username, challenge_bytes)
        smb_auth = b"\xffSMB" + b"\x00" * 28 + auth_msg
        packets.append((t + 0.12, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=VICTIM_IP, dst=DC_IP) /
                         TCP(sport=sport, dport=445, flags="PA",
                             seq=10001 + len(smb_negotiate),
                             ack=20001 + len(smb_challenge)) /
                         Raw(load=smb_auth)))

        t += random.uniform(30, 90)

    # Also generate NTLM over HTTP (proxy auth)
    t_http = ts + 900
    sport = random.randint(49152, 65535)
    http_ntlm_negotiate = b"GET / HTTP/1.1\r\nHost: intranet.corp.local\r\nAuthorization: NTLM " + base64.b64encode(_build_ntlmssp_negotiate()) + b"\r\n\r\n"
    packets.append((t_http, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                     IP(src=VICTIM_IP, dst="10.10.50.100") /
                     TCP(sport=sport, dport=80, flags="PA", seq=40000, ack=50000) /
                     Raw(load=http_ntlm_negotiate)))

    # HTTP 401 with NTLM challenge
    challenge_hdr = _build_ntlmssp_challenge(b"\x01\x23\x45\x67\x89\xab\xcd\xef")
    http_401 = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " + base64.b64encode(challenge_hdr) + b"\r\nContent-Length: 0\r\n\r\n"
    # The raw NTLMSSP sig is in the base64 decoded payload, so the detector
    # would need base64 awareness — let's also put a raw NTLMSSP in TCP:
    packets.append((t_http + 0.1, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                     IP(src="10.10.50.100", dst=VICTIM_IP) /
                     TCP(sport=80, dport=sport, flags="PA", seq=50000, ack=40000 + len(http_ntlm_negotiate)) /
                     Raw(load=challenge_hdr)))

    # Auth response with raw NTLMSSP
    auth_payload = _build_ntlmssp_auth("CORPDOMAIN", "web.svc.account", b"\x01\x23\x45\x67\x89\xab\xcd\xef")
    packets.append((t_http + 0.2, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                     IP(src=VICTIM_IP, dst="10.10.50.100") /
                     TCP(sport=sport, dport=80, flags="PA",
                         seq=40000 + len(http_ntlm_negotiate), ack=50000 + len(challenge_hdr)) /
                     Raw(load=auth_payload)))

    print(f"  [+] NTLM Hashes: {len(exchanges)} SMB exchanges + 1 HTTP NTLM exchange")


# ═══════════════════════════════════════════════════════════════════════════
# 5. CLEARTEXT CREDENTIALS
# ═══════════════════════════════════════════════════════════════════════════
def generate_cleartext_creds(packets, ts):
    """
    Generates cleartext credential traffic:
    - HTTP Basic Authentication
    - FTP USER/PASS
    - HTTP form POST with username/password fields
    - SMTP AUTH LOGIN
    """
    t = ts + 700

    # --- HTTP Basic Auth (multiple requests) ---
    creds = [
        ("admin", "P@ssw0rd2024!"),
        ("deploy.svc", "Svc#Deploy99"),
        ("jdoe", "Welcome1!"),
    ]
    for user, passwd in creds:
        sport = random.randint(49152, 65535)
        b64 = base64.b64encode(f"{user}:{passwd}".encode()).decode()
        http_req = (
            f"GET /admin/dashboard HTTP/1.1\r\n"
            f"Host: internal-app.corp.local:8080\r\n"
            f"Authorization: Basic {b64}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
            f"Accept: text/html\r\n\r\n"
        )
        packets.append((t, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=VICTIM_IP, dst=WEB_SERVER_IP) /
                         TCP(sport=sport, dport=8080, flags="PA", seq=60000, ack=70000) /
                         Raw(load=http_req.encode())))

        # 200 OK response
        http_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 45\r\n\r\n<html><body>Admin Dashboard</body></html>"
        packets.append((t + 0.1, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                         IP(src=WEB_SERVER_IP, dst=VICTIM_IP) /
                         TCP(sport=8080, dport=sport, flags="PA", seq=70000, ack=60000 + len(http_req)) /
                         Raw(load=http_resp)))
        t += random.uniform(15, 45)

    # --- FTP Login ---
    t_ftp = ts + 1000
    ftp_sport = random.randint(49152, 65535)

    # FTP Banner
    packets.append((t_ftp, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                     IP(src=FTP_SERVER_IP, dst=VICTIM_IP) /
                     TCP(sport=21, dport=ftp_sport, flags="PA", seq=80000, ack=90000) /
                     Raw(load=b"220 FTP Server Ready\r\n")))

    # USER
    packets.append((t_ftp + 1, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                     IP(src=VICTIM_IP, dst=FTP_SERVER_IP) /
                     TCP(sport=ftp_sport, dport=21, flags="PA", seq=90000, ack=80021) /
                     Raw(load=b"USER ftpadmin\r\n")))

    # 331
    packets.append((t_ftp + 1.5, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                     IP(src=FTP_SERVER_IP, dst=VICTIM_IP) /
                     TCP(sport=21, dport=ftp_sport, flags="PA", seq=80021, ack=90014) /
                     Raw(load=b"331 Password required\r\n")))

    # PASS
    packets.append((t_ftp + 2, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                     IP(src=VICTIM_IP, dst=FTP_SERVER_IP) /
                     TCP(sport=ftp_sport, dport=21, flags="PA", seq=90014, ack=80043) /
                     Raw(load=b"PASS FtpSecure#2024!\r\n")))

    # 230 Logged in
    packets.append((t_ftp + 2.5, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                     IP(src=FTP_SERVER_IP, dst=VICTIM_IP) /
                     TCP(sport=21, dport=ftp_sport, flags="PA", seq=80043, ack=90035) /
                     Raw(load=b"230 User logged in\r\n")))

    # --- HTTP Form POST ---
    t_form = ts + 1100
    form_sport = random.randint(49152, 65535)
    form_body = "username=admin.portal&password=Str0ngP%40ss!&remember=on"
    form_req = (
        f"POST /login HTTP/1.1\r\n"
        f"Host: portal.corp.local\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(form_body)}\r\n"
        f"User-Agent: Mozilla/5.0\r\n\r\n"
        f"{form_body}"
    )
    packets.append((t_form, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                     IP(src=VICTIM_IP, dst=WEB_SERVER_IP) /
                     TCP(sport=form_sport, dport=80, flags="PA", seq=100000, ack=110000) /
                     Raw(load=form_req.encode())))

    # --- SMTP AUTH LOGIN ---
    t_smtp = ts + 1200
    smtp_sport = random.randint(49152, 65535)
    packets.append((t_smtp, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                     IP(src=VICTIM_IP, dst="10.10.50.40") /
                     TCP(sport=smtp_sport, dport=25, flags="PA", seq=120000, ack=130000) /
                     Raw(load=b"AUTH LOGIN\r\n")))
    # Base64 username
    packets.append((t_smtp + 1, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                     IP(src=VICTIM_IP, dst="10.10.50.40") /
                     TCP(sport=smtp_sport, dport=25, flags="PA", seq=120012, ack=130020) /
                     Raw(load=base64.b64encode(b"mailuser@corp.local") + b"\r\n")))

    print(f"  [+] Cleartext Creds: {len(creds)} HTTP Basic + FTP login + form POST + SMTP AUTH")


# ═══════════════════════════════════════════════════════════════════════════
# 6. DATA EXFILTRATION — Large asymmetric outbound transfer
# ═══════════════════════════════════════════════════════════════════════════
def generate_data_exfil(packets, ts):
    """
    Simulates data exfiltration:
    - Large outbound transfer over HTTPS (443) to unusual destination
    - High out/in byte ratio (victim sends big chunks, receives only ACKs)
    - ~5MB total outbound
    """
    t = ts + 1500
    sport = random.randint(49152, 65535)
    chunk_size = 1400  # typical MSS
    total_exfil = 5 * 1024 * 1024  # 5 MB
    num_chunks = total_exfil // chunk_size
    seq = 200000

    # SYN
    packets.append((t, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                     IP(src=VICTIM_IP, dst=EXFIL_IP) /
                     TCP(sport=sport, dport=443, flags="S", seq=seq)))
    # SYN-ACK
    packets.append((t + 0.05, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                     IP(src=EXFIL_IP, dst=VICTIM_IP) /
                     TCP(sport=443, dport=sport, flags="SA", seq=300000, ack=seq + 1)))

    t += 0.1
    current_seq = seq + 1
    ack_seq = 300001

    for i in range(num_chunks):
        # Large outbound data chunk
        data = _rand_payload(chunk_size)
        packets.append((t, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=VICTIM_IP, dst=EXFIL_IP) /
                         TCP(sport=sport, dport=443, flags="PA",
                             seq=current_seq, ack=ack_seq) /
                         Raw(load=data)))
        current_seq += chunk_size

        # Small ACK back (every few packets to save pcap size)
        if i % 8 == 0:
            packets.append((t + 0.001, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                             IP(src=EXFIL_IP, dst=VICTIM_IP) /
                             TCP(sport=443, dport=sport, flags="A",
                                 seq=ack_seq, ack=current_seq)))

        t += random.uniform(0.0005, 0.003)

        # Progress for large generation
        if i % 500 == 0 and i > 0:
            pct = int(i / num_chunks * 100)

    # === Second exfil channel — smaller but to different destination ===
    exfil2_ip = "178.62.44.133"
    t2 = ts + 2000
    sport2 = random.randint(49152, 65535)
    seq2 = 400000

    packets.append((t2, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                     IP(src=VICTIM_IP, dst=exfil2_ip) /
                     TCP(sport=sport2, dport=8443, flags="S", seq=seq2)))
    packets.append((t2 + 0.05, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                     IP(src=exfil2_ip, dst=VICTIM_IP) /
                     TCP(sport=8443, dport=sport2, flags="SA", seq=500000, ack=seq2 + 1)))

    t2 += 0.1
    cs2 = seq2 + 1
    for i in range(1500):  # ~2 MB
        data = _rand_payload(chunk_size)
        packets.append((t2, Ether(src=VICTIM_MAC, dst=GW_MAC) /
                         IP(src=VICTIM_IP, dst=exfil2_ip) /
                         TCP(sport=sport2, dport=8443, flags="PA",
                             seq=cs2, ack=500001) /
                         Raw(load=data)))
        cs2 += chunk_size
        if i % 10 == 0:
            packets.append((t2 + 0.001, Ether(src=GW_MAC, dst=VICTIM_MAC) /
                             IP(src=exfil2_ip, dst=VICTIM_IP) /
                             TCP(sport=8443, dport=sport2, flags="A",
                                 seq=500001, ack=cs2)))
        t2 += random.uniform(0.0005, 0.003)

    print(f"  [+] Data Exfil: ~5MB to {EXFIL_IP}:443 + ~2MB to {exfil2_ip}:8443")


# ═══════════════════════════════════════════════════════════════════════════
# MAIN — Assemble and write PCAP
# ═══════════════════════════════════════════════════════════════════════════

def generate_test_pcap(
    output_path: str,
    progress_cb=None,
    status_cb=None,
) -> str:
    """Generate a synthetic PCAP with all 5 threat types.

    This is the programmatic API used by the GUI and CLI.

    Args:
        output_path: Destination ``.pcap`` file path.
        progress_cb: Optional ``(percent, message)`` callback.
        status_cb: Optional ``(message)`` callback.

    Returns:
        The *output_path* written to.
    """
    pcb = progress_cb or (lambda *a: None)
    scb = status_cb or (lambda *a: None)

    packets = []
    ts = BASE_TIME

    scb("Generating background traffic...")
    pcb(5, "Background traffic...")
    generate_background_traffic(packets, ts)

    scb("Generating C2 beaconing...")
    pcb(15, "C2 beaconing...")
    generate_c2_beaconing(packets, ts)

    scb("Generating DNS tunneling...")
    pcb(30, "DNS tunneling...")
    generate_dns_tunneling(packets, ts)

    scb("Generating NTLM exchanges...")
    pcb(50, "NTLM authentication...")
    generate_ntlm_exchange(packets, ts)

    scb("Generating cleartext credentials...")
    pcb(65, "Cleartext credentials...")
    generate_cleartext_creds(packets, ts)

    scb("Generating data exfiltration...")
    pcb(75, "Data exfiltration (~7MB)...")
    generate_data_exfil(packets, ts)

    scb("Writing PCAP file...")
    pcb(95, "Sorting and writing packets...")
    packets.sort(key=lambda x: x[0])
    pkt_list = []
    for timestamp, pkt in packets:
        pkt.time = timestamp
        pkt_list.append(pkt)
    wrpcap(output_path, pkt_list)

    pcb(100, "Test PCAP ready")
    scb(f"Generated {len(pkt_list):,} packets")
    return output_path


def main():
    output_file = sys.argv[1] if len(sys.argv) > 1 else "test_capture.pcap"

    print()
    print("=" * 60)
    print("  PCAP BLOODHOUND — Test Capture Generator")
    print("  Security 360, LLC DBA NEATLABS™")
    print("=" * 60)
    print()
    print(f"  Generating synthetic threat traffic...")
    print(f"  Output: {output_file}")
    print()

    packets = []  # list of (timestamp, packet)
    ts = BASE_TIME

    generate_background_traffic(packets, ts)
    generate_c2_beaconing(packets, ts)
    generate_dns_tunneling(packets, ts)
    generate_ntlm_exchange(packets, ts)
    generate_cleartext_creds(packets, ts)
    generate_data_exfil(packets, ts)

    # Sort by timestamp
    packets.sort(key=lambda x: x[0])

    print()
    print(f"  Sorting {len(packets):,} total packets by timestamp...")

    # Set packet timestamps and write
    pkt_list = []
    for timestamp, pkt in packets:
        pkt.time = timestamp
        pkt_list.append(pkt)

    wrpcap(output_file, pkt_list)
    file_size = os.path.getsize(output_file)

    print()
    print(f"  ✓ Written: {output_file}")
    print(f"  ✓ Packets: {len(pkt_list):,}")
    print(f"  ✓ Size:    {file_size / 1024 / 1024:.1f} MB")
    print()
    print("  Expected Bloodhound findings:")
    print("  ├── C2 Beaconing:     2 beacon profiles (60s + 30s intervals)")
    print("  ├── DNS Tunneling:    2 tunnel domains (high-entropy subdomains)")
    print("  ├── NTLM Hashes:      3 SMB + 1 HTTP NTLM exchange")
    print("  ├── Cleartext Creds:  3 HTTP Basic + FTP + form POST + SMTP")
    print("  └── Data Exfil:       2 large outbound flows (~5MB + ~2MB)")
    print()
    print(f"  Load into Bloodhound:  python pcap_bloodhound.py")
    print()


if __name__ == "__main__":
    main()
