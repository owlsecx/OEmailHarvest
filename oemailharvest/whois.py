from __future__ import annotations

import subprocess

from .colour_design_system import C, _ask, _err, _info, _warn, col
from .deps import HAVE_DEPS
from .domain_helpers import clean_domain
from .http_session import _make_session

# ═══════════════════════════════════════════════════════════════
# WHOIS LOOKUP (informational)
# ═══════════════════════════════════════════════════════════════


def action_whois(domain: str = ""):
    """Quick WHOIS via whois.domaintools.com public page or system whois."""
    if not domain:
        domain = clean_domain(_ask("Domain for WHOIS", "example.com"))
    if not domain:
        _err("Invalid domain."); return

    print()
    print(col(f"  ┌─ WHOIS: {domain}", C.YL, C.B))
    print()

    # Try system whois binary first
    try:
        import subprocess
        out = subprocess.run(
            ["whois", domain],
            stdout    = subprocess.PIPE,
            stderr    = subprocess.PIPE,
            timeout   = 15,
        )
        text = out.stdout.decode("utf-8", errors="ignore")
        if text.strip():
            interesting = [
                "Registrar", "Registry", "Creation Date",
                "Updated Date", "Expiry Date", "Expiration Date",
                "Name Server", "DNSSEC", "Registrant",
                "Admin Email", "Tech Email",
            ]
            for line in text.splitlines():
                for key in interesting:
                    if line.strip().lower().startswith(key.lower()):
                        print(f"    {col(line.strip(), C.WH)}")
            return
    except (FileNotFoundError, Exception):
        pass

    # Fallback: RDAP
    try:
        if not HAVE_DEPS:
            _warn("requests not installed."); return
        sess = _make_session()
        r    = sess.get(
            f"https://rdap.org/domain/{domain}", timeout=10
        )
        if r.status_code == 200:
            data = r.json()
            _info(f"Handle : {data.get('handle','')}")
            _info(f"LDH    : {data.get('ldhName','')}")
            for event in data.get("events", []):
                _info(f"{event.get('eventAction','event'):12}: "
                      f"{event.get('eventDate','')[:10]}")
    except Exception as exc:
        _err(f"WHOIS/RDAP failed: {exc}")
