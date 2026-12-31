from __future__ import annotations

import os
import sys
import time

from .action_harvest import action_harvest
from .action_whois_menu import action_whois_menu
from .banner import banner
from .colour_design_system import C, _warn, col, sep
from .deps import HAVE_DEPS, HAVE_DNS
from .email_audit import action_compare, action_email_security, action_pattern_guess, action_sandbox
from .help_screen import show_help
from .identity_constants import DEV, SITE, TOOL_NAME

# ═══════════════════════════════════════════════════════════════
# MAIN MENU
# ═══════════════════════════════════════════════════════════════


MENU_ITEMS = [
    ("1", "Harvest",   "emails & subdomains via OSINT",   action_harvest),
    ("2", "WHOIS",     "domain registration info",        action_whois_menu),
    ("3", "Email Sec", "SPF, DMARC, DKIM, MTA-STS audit", action_email_security),
    ("4", "Guess",     "pattern-based email candidates",  action_pattern_guess),
    ("5", "Sandbox",   "offline self-test (no network)",  action_sandbox),
    ("6", "Help",      "sources, usage & requirements",   show_help),
    ("7", "Compare",   "what is new since an old report", action_compare),
]

def main_menu():
    while True:
        banner()

        dep_s = (
            col("✔ requests + beautifulsoup4 installed", C.GR)
            if HAVE_DEPS
            else col("✘  pip install requests beautifulsoup4", C.RD)
        )
        dns_s = (
            col("✔ dnspython (brute-force enabled)", C.GR)
            if HAVE_DNS
            else col("○  pip install dnspython  (optional)", C.DM)
        )
        print(f"  {dep_s}")
        print(f"  {dns_s}")
        print()

        for key, name, desc, _ in MENU_ITEMS:
            print(
                f"  {col(f'[{key}]', C.YL)}"
                f"  {col(name, C.WH):<18}"
                f"  {col(f'─ {desc}', C.DM)}"
            )
        print()
        print(f"  {col('[X]', C.RD)}  {col('Exit', C.RD)}")
        print()
        sep()

        choice = ""
        try:
            choice = input(
                col("  [>>] Select: ", C.YL)
            ).strip().upper()
        except (EOFError, KeyboardInterrupt):
            choice = "X"

        matched = False
        for key, _, _, fn in MENU_ITEMS:
            if choice == key:
                fn()
                matched = True
                break

        if not matched:
            if choice in ("X", "Q", "0"):
                os.system("cls" if os.name == "nt" else "clear")
                print(col(
                    f"\n  [✔] {TOOL_NAME} closed.  {DEV}  ·  {SITE}\n",
                    C.CY,
                ))
                sys.exit(0)
            else:
                _warn("Invalid choice.")
                time.sleep(0.5)
