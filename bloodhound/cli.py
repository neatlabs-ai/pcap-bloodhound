"""
Command-line interface for PCAP Bloodhound.

Supports three modes:

*  ``bloodhound`` — launch the GUI (default).
*  ``bloodhound analyse capture.pcap -o report.json`` — headless
   analysis with JSON output.
*  ``bloodhound generate-test -o test.pcap`` — create a synthetic
   test capture.

Examples::

    # GUI mode
    python -m bloodhound

    # Headless analysis
    python -m bloodhound analyse capture.pcap --output report.json

    # Generate test PCAP
    python -m bloodhound generate-test --output test_capture.pcap
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from typing import List, Optional

from bloodhound.config import __version__, setup_logging


def build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser.

    Returns:
        Configured :class:`argparse.ArgumentParser`.
    """
    parser = argparse.ArgumentParser(
        prog="bloodhound",
        description="PCAP Bloodhound — Passive Network Threat Hunter",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Enable debug logging.",
    )

    subparsers = parser.add_subparsers(dest="command")

    # --- analyse sub-command ---
    analyse = subparsers.add_parser(
        "analyse", aliases=["analyze"],
        help="Analyse a PCAP file (headless, no GUI).",
    )
    analyse.add_argument("pcap", help="Path to .pcap or .pcapng file.")
    analyse.add_argument(
        "-o", "--output", default=None,
        help="Output JSON report path (default: stdout summary).",
    )

    # --- generate-test sub-command ---
    gen_test = subparsers.add_parser(
        "generate-test",
        help="Generate a synthetic test PCAP.",
    )
    gen_test.add_argument(
        "-o", "--output", default="test_capture.pcap",
        help="Output file path (default: test_capture.pcap).",
    )

    return parser


def run_cli(argv: Optional[List[str]] = None) -> int:
    """Parse arguments and dispatch to the appropriate handler.

    Args:
        argv: Argument list (defaults to ``sys.argv[1:]``).

    Returns:
        Exit code (0 for success).
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    level = logging.DEBUG if args.verbose else logging.INFO
    setup_logging(level)

    if args.command in ("analyse", "analyze"):
        return _cmd_analyse(args)
    elif args.command == "generate-test":
        return _cmd_generate_test(args)
    else:
        # No sub-command → launch GUI
        return _cmd_gui()


def _cmd_gui() -> int:
    """Launch the graphical interface."""
    try:
        from bloodhound.gui.app import PCAPBloodhound
    except ImportError as exc:
        print(
            f"[!] GUI dependencies missing: {exc}\n"
            f"    Install with:  pip install customtkinter matplotlib\n"
            f"    Or use headless mode:  bloodhound analyse <file.pcap>",
            file=sys.stderr,
        )
        return 1

    app = PCAPBloodhound()
    app.mainloop()
    return 0


def _cmd_analyse(args: argparse.Namespace) -> int:
    """Run headless analysis on a PCAP file."""
    from bloodhound.analyzer import PcapAnalyzer
    from bloodhound.exporters import export_json

    log = logging.getLogger("bloodhound.cli")

    def progress_cb(pct: int, msg: str) -> None:
        print(f"\r  [{pct:3d}%] {msg}", end="", flush=True)

    def status_cb(msg: str) -> None:
        log.info(msg)

    print(f"\n  PCAP Bloodhound v{__version__}")
    print(f"  Analysing: {args.pcap}\n")

    try:
        analyzer = PcapAnalyzer(
            args.pcap,
            progress_cb=progress_cb,
            status_cb=status_cb,
        )
        results, stats = analyzer.analyze()
    except RuntimeError as exc:
        print(f"\n\n  [!] {exc}", file=sys.stderr)
        return 1

    print("\n")

    # Print summary
    total = sum(len(v) for v in results.values())
    print(f"  Packets:    {stats['total_packets']:,}")
    print(f"  Duration:   {stats.get('capture_duration', 0):.1f}s")
    print(f"  Findings:   {total}")
    print()
    for category, findings in results.items():
        count = len(findings)
        marker = "✗" if count > 0 else "✓"
        print(f"    {marker}  {category}: {count}")

    if args.output:
        export_json(results, stats, args.pcap, args.output)
        print(f"\n  Report saved: {args.output}")

    print()
    return 0


def _cmd_generate_test(args: argparse.Namespace) -> int:
    """Generate a synthetic test PCAP."""
    from bloodhound.test_pcap_generator import generate_test_pcap

    def progress_cb(pct: int, msg: str) -> None:
        print(f"\r  [{pct:3d}%] {msg}", end="", flush=True)

    def status_cb(msg: str) -> None:
        pass

    print(f"\n  PCAP Bloodhound v{__version__}")
    print(f"  Generating test capture: {args.output}\n")

    generate_test_pcap(args.output, progress_cb, status_cb)
    print(f"\n\n  ✓ Written: {args.output}\n")
    return 0
