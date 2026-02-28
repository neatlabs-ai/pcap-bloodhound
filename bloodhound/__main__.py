"""
Allow running as ``python -m bloodhound``.
"""

import sys

from bloodhound.cli import run_cli

sys.exit(run_cli())
