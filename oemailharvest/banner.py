from __future__ import annotations

import os
import sys

from .colour_design_system import C, col, sep
from .deps import HAVE_DEPS, HAVE_DNS
from .identity_constants import CATEGORY, DEV, SITE, TOOL_NAME, VERSION, YEAR

# ═══════════════════════════════════════════════════════════════
# BANNER
# ═══════════════════════════════════════════════════════════════


BANNER_ART = r"""
   ___  ____               _ __  __
  / _ \/ ____ _  ___ _  __(_) / / /  ___ _____  _____ ___ / /_
 / // / _// // // -_)| |/ / / _ \/ _ `/ __/ |/ / -_|_-</ __/
/____/___/\_,_/ \__/ |___/_/_//_/\_,_/_/  |___/\__/___/\__/"""

def banner(subtitle: str = "Email & Subdomain OSINT"):
    if sys.stdout.isatty():
        os.system("cls" if os.name == "nt" else "clear")
    print(col(BANNER_ART, C.CY, C.B))
    print()
    print(
        col(f"  {TOOL_NAME}", C.CY, C.B) +
        col(f"  —  {subtitle}  ·  {VERSION}", C.MG)
    )
    print(col(f"  {DEV}  ·  {SITE}  ·  {YEAR}  ·  {CATEGORY}", C.DM))

    dep_icon = col("✔ deps OK", C.GR) if HAVE_DEPS else col("✘ missing deps", C.RD)
    dns_icon = col("✔ dnspython", C.GR) if HAVE_DNS else col("○ dnspython (optional)", C.DM)
    print(f"  {dep_icon}   {dns_icon}")
    sep()
    print()
