from __future__ import annotations

from .banner import banner
from .colour_design_system import _ask, _err, _pause, sep
from .domain_helpers import clean_domain
from .whois import action_whois

# ═══════════════════════════════════════════════════════════════
# ACTION — WHOIS STANDALONE
# ═══════════════════════════════════════════════════════════════


def action_whois_menu():
    banner("WHOIS Lookup")
    raw    = _ask("Domain", "example.com")
    domain = clean_domain(raw)
    if domain:
        action_whois(domain)
    else:
        _err("Invalid domain.")
    print()
    sep()
    _pause()
