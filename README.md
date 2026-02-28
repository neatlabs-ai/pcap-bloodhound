# 🩸 Neatlabs™ PCAP Bloodhound

**Passive Network Threat Hunter** — Surfaces what Wireshark buries.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen.svg)]()

Drop a PCAP. Get findings. No manual filtering.

---

## What It Finds

| Engine | Technique | Severity |
|--------|-----------|----------|
| **C2 Beaconing** | Coefficient of variation on connection intervals | CRITICAL–MEDIUM |
| **DNS Tunneling** | Shannon entropy scoring on subdomain labels | CRITICAL–MEDIUM |
| **NTLM Hashes** | NTLMSSP signature parsing (Types 1/2/3) | CRITICAL–MEDIUM |
| **Cleartext Creds** | HTTP Basic Auth, FTP, SMTP AUTH, form POST | CRITICAL–HIGH |
| **Data Exfiltration** | Flow volume asymmetry + statistical outliers | CRITICAL–MEDIUM |

## Quick Start

### Install

```bash
# Clone
git clone https://github.com/neatlabs/pcap-bloodhound.git
cd pcap-bloodhound

# Install with GUI support
pip install -r requirements.txt

# Or install as a package
pip install -e ".[gui]"
```

### GUI Mode (Default)

```bash
python -m bloodhound
```

Click **SELECT PCAP FILE** to load a capture, or click **GENERATE TEST PCAP** to create a synthetic capture that triggers all 5 detection engines.

### CLI / Headless Mode

```bash
# Analyse a PCAP and print summary
python -m bloodhound analyse capture.pcap

# Analyse and export JSON report
python -m bloodhound analyse capture.pcap --output report.json

# Generate a test PCAP
python -m bloodhound generate-test --output test_capture.pcap

# Verbose logging
python -m bloodhound -v analyse capture.pcap
```

### As a Library

```python
from bloodhound.analyzer import PcapAnalyzer
from bloodhound.config import DetectionConfig

# Custom thresholds
config = DetectionConfig()
config.beaconing.cv_threshold = 0.10
config.dns_tunnel.entropy_threshold = 4.0

analyzer = PcapAnalyzer("capture.pcap", config=config)
results, stats = analyzer.analyze()

for finding in results["beaconing"]:
    print(f"Beacon: {finding['src']} → {finding['dst']}:{finding['dst_port']} "
          f"CV={finding['cv']}")
```

## Detection Methodology

### C2 Beaconing

Implants call home at regular intervals. Bloodhound calculates the **coefficient of variation** (CV = σ/μ) of inter-arrival times for every outbound connection pair:

- **CV < 0.05** → nearly metronomic → **CRITICAL**
- **CV < 0.10** → tight jitter → **HIGH**
- **CV ≤ 0.15** → moderate jitter → **MEDIUM**
- Normal browsing: CV > 0.8

This catches Cobalt Strike, Sliver, Mythic, and custom implants regardless of encryption, domain fronting, or IP reputation.

### DNS Tunneling

Tools like iodine, dnscat2, and dns2tcp encode data in subdomain labels. Bloodhound measures:

- **Shannon entropy** (normal domains: 2.5–3.2 bits; tunneling: > 3.8 bits)
- **Subdomain length** (normal: < 30 chars; tunneling: 40–63 chars)
- **Query type distribution** (TXT, NULL, CNAME indicate tunneling)

### NTLM Hash Extraction

Parses the `NTLMSSP\x00` signature in TCP payloads to extract:

- **Type 1 (Negotiate)** — authentication initiated
- **Type 2 (Challenge)** — 8-byte server challenge
- **Type 3 (Authenticate)** — domain, username, and NTLMv1/v2 response hashes

These hashes can be cracked offline with Hashcat or John the Ripper.

### Cleartext Credentials

Scans for authentication material transmitted without encryption:

- `Authorization: Basic <base64>` headers (decoded)
- FTP `USER` / `PASS` commands
- HTTP form `POST` fields matching credential patterns
- SMTP `AUTH LOGIN` / `AUTH PLAIN`

### Data Exfiltration

Flags large asymmetric outbound flows using two signals:

- **Volume** > 1 MB outbound
- **Asymmetry** > 5:1 out/in byte ratio
- **Statistical outlier** > 3× the 75th percentile

## Project Structure

```
pcap-bloodhound/
├── bloodhound/
│   ├── __init__.py          # Package metadata
│   ├── __main__.py          # python -m bloodhound entry point
│   ├── analyzer.py          # PCAP processor + orchestrator
│   ├── cli.py               # argparse CLI (GUI + headless)
│   ├── config.py            # Thresholds, theme, logging
│   ├── test_pcap_generator.py
│   ├── detectors/
│   │   ├── __init__.py      # Public API
│   │   ├── beaconing.py     # C2 beacon detection
│   │   ├── credentials.py   # Cleartext credential detection
│   │   ├── dns_tunnel.py    # DNS tunneling detection
│   │   ├── exfiltration.py  # Data exfil profiling
│   │   └── ntlm.py          # NTLM hash extraction
│   ├── exporters/
│   │   └── __init__.py      # JSON report export
│   └── gui/
│       ├── __init__.py
│       ├── app.py           # Main application window
│       └── renderers.py     # Finding card renderers
├── tests/
│   └── test_detectors.py    # Unit tests for all 5 engines
├── pyproject.toml           # PEP 621 project metadata
├── requirements.txt
├── LICENSE                  # Apache 2.0
└── README.md
```

## Configuration

All detection thresholds are configurable via `DetectionConfig`:

```python
from bloodhound.config import DetectionConfig

config = DetectionConfig()

# Beaconing
config.beaconing.cv_threshold = 0.15       # Max CV to flag
config.beaconing.min_connections = 8        # Min connections to evaluate

# DNS Tunneling
config.dns_tunnel.entropy_threshold = 3.8   # Shannon entropy floor
config.dns_tunnel.length_threshold = 50     # Subdomain length floor

# Data Exfiltration
config.exfil.bytes_threshold = 1_000_000    # 1 MB minimum
config.exfil.ratio_threshold = 5.0          # Out/in ratio
```

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
python -m pytest tests/ -v

# Run tests with coverage
python -m pytest tests/ --cov=bloodhound --cov-report=term-missing

# Lint
ruff check bloodhound/

# Type check
mypy bloodhound/
```

## Requirements

- **Python 3.10+**
- **Core:** scapy, numpy
- **GUI:** customtkinter, matplotlib (optional — CLI works without them)

## License

Apache License 2.0 — see [LICENSE](LICENSE).

## Author

**Security 360, LLC DBA NEATLABS™**
Service-Disabled Veteran-Owned Small Business (SDVOSB)
CMMC & Cybersecurity Consulting for the Defense Industrial Base
