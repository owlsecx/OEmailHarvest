from __future__ import annotations

import os
import subprocess

from .colour_design_system import C, _ask, _dbg, _err, _info, _warn, col
from .deps import HAVE_DEPS
from .domain_helpers import clean_domain
from .http_session import _make_session

# ═══════════════════════════════════════════════════════════════
# WHOIS LOOKUP (informational)
# ═══════════════════════════════════════════════════════════════


def action_whois(domain: str = ""):
    """Quick WHOIS via the system whois program, or RDAP without it."""
    if not domain:
        domain = clean_domain(_ask("Domain for WHOIS", "example.com"))
    if not domain:
        _err("Invalid domain."); return

    print()
    print(col(f"  ┌─ WHOIS: {domain}", C.YL, C.B))
    print()

    # Try system whois binary first (without the libraries of a bundled build)
    env = dict(os.environ)
    env.pop("LD_LIBRARY_PATH", None)
    if env.get("LD_LIBRARY_PATH_ORIG"):
        env["LD_LIBRARY_PATH"] = env["LD_LIBRARY_PATH_ORIG"]
    try:
        out = subprocess.run(
            ["whois", domain],
            stdout    = subprocess.PIPE,
            stderr    = subprocess.PIPE,
            timeout   = 15,
            env       = env,
        )
        text = out.stdout.decode("utf-8", errors="ignore")
    except Exception as exc:
        _dbg(f"whois: {exc}")
        text = ""
    lines = [l.strip() for l in text.splitlines()
             if l.strip() and not l.lstrip().startswith(("%", "#", ">>>"))]
    if lines:
        interesting = (
            "registrar", "registry", "creation date",
            "updated date", "expiry date", "expiration date",
            "name server", "dnssec", "registrant",
            "admin email", "tech email",
        )
        # other registries use other field names: then show the answer as it is
        for line in [l for l in lines if l.lower().startswith(interesting)] or lines[:40]:
            print(f"    {col(line, C.WH)}")
        return

    # Fallback: RDAP
    if not HAVE_DEPS:
        _warn("requests not installed."); return
    try:
        r = _make_session().get(f"https://rdap.org/domain/{domain}", timeout=10)
        if r.status_code == 200:
            data = r.json()
            _info(f"Handle : {data.get('handle','')}")
            _info(f"LDH    : {data.get('ldhName','')}")
            for event in data.get("events", []):
                _info(f"{event.get('eventAction','event'):12}: "
                      f"{event.get('eventDate','')[:10]}")
        elif r.status_code == 404:
            _warn("Not found in RDAP: not registered, or its registry has no RDAP.")
        else:
            _err(f"WHOIS/RDAP failed: HTTP {r.status_code}")
    except Exception as exc:
        _err(f"WHOIS/RDAP failed: {exc}")
