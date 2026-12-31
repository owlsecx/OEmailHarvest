from __future__ import annotations

from pathlib import Path

# ═══════════════════════════════════════════════════════════════
# IDENTITY
# ═══════════════════════════════════════════════════════════════


TOOL_NAME = "OEmailHarvest"
VERSION   = "2.0.0"
DEV       = "khaled.s.haddad"
SITE      = "owlsec.org"
YEAR      = "2026"
CATEGORY  = "ORecon"

REPORT_DIR = Path("oemailharvest_reports")

UA = f"{TOOL_NAME}/{VERSION} (+{SITE})"

DEFAULT_TIMEOUT   = 20   # seconds
DEFAULT_RETRIES   = 2
MAX_SHOW          = 100  # items before truncating in terminal
MAX_BRUTE_THREADS = 30
VERIFY_TLS        = True
