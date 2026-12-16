from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import List
import re
import socket

from .banner import banner
from .colour_design_system import C, _ask, _confirm, _dbg, _err, _ok, _pause, _warn, col, sep
from .deps import HAVE_DNS, dns
from .domain_helpers import _extract_emails, clean_domain
from .identity_constants import DEV, MAX_SHOW, REPORT_DIR, SITE, TOOL_NAME, VERSION
from .regex import EMAIL_RE, OBFUSCATED_RE

# ═══════════════════════════════════════════════════════════════
# v1.0 — EMAIL SECURITY AUDIT / PATTERN GUESSER / SANDBOX / HTML
# ═══════════════════════════════════════════════════════════════


def _dns_txt(name: str) -> List[str]:
    out = []
    if HAVE_DNS:
        try:
            for r in dns.resolver.resolve(name, "TXT"):
                out.append("".join(
                    p.decode() if isinstance(p, bytes) else str(p) for p in r.strings
                ))
        except Exception as exc:
            _dbg(f"TXT {name}: {exc}")
        return out
    # stdlib fallback via dig-like? skip
    return out


def _dns_mx(domain: str) -> List[str]:
    out = []
    if HAVE_DNS:
        try:
            for r in dns.resolver.resolve(domain, "MX"):
                out.append(f"{int(r.preference)} {str(r.exchange).rstrip('.')}")
        except Exception as exc:
            _dbg(f"MX {domain}: {exc}")
        return out
    try:
        answers = socket.getaddrinfo(domain, None)
        # no MX via getaddrinfo — leave empty
    except Exception:
        pass
    return out


def action_email_security(domain: str = ""):
    """Audit MX / SPF / DMARC / DKIM selectors (common)."""
    banner("Email Security Audit")
    if not domain:
        domain = clean_domain(_ask("Domain", "example.com"))
    if not domain:
        _err("No domain."); _pause(); return
    if not HAVE_DNS:
        _warn("dnspython recommended for full audit (pip install dnspython)")
    print(col(f"  ┌─ EMAIL SECURITY: {domain}", C.YL, C.B))
    print()
    mx = _dns_mx(domain)
    if mx:
        _ok(f"MX records ({len(mx)})")
        for m in mx:
            print(f"     {col(m, C.WH)}")
    else:
        _warn("No MX records found")
    spf = [t for t in _dns_txt(domain) if "v=spf1" in t.lower()]
    if spf:
        _ok("SPF present")
        for t in spf:
            print(f"     {col(t[:120], C.DM)}")
    else:
        _warn("No SPF TXT (v=spf1) on apex")
    dmarc = _dns_txt(f"_dmarc.{domain}")
    dmarc = [t for t in dmarc if "v=DMARC1" in t.upper()]
    if dmarc:
        _ok("DMARC present")
        for t in dmarc:
            print(f"     {col(t[:120], C.DM)}")
            pol = re.search(r"p=([a-zA-Z]+)", t)
            if pol:
                print(f"     policy={col(pol.group(1), C.YL)}")
    else:
        _warn("No DMARC record at _dmarc." + domain)
    # Common DKIM selectors
    selectors = ["default", "google", "selector1", "selector2",
                 "k1", "s1", "s2", "mail", "dkim"]
    found_dkim = []
    for sel in selectors:
        txts = _dns_txt(f"{sel}._domainkey.{domain}")
        for t in txts:
            if "v=DKIM1" in t.upper() or "p=" in t:
                found_dkim.append((sel, t[:100]))
    if found_dkim:
        _ok(f"DKIM selectors found: {len(found_dkim)}")
        for sel, t in found_dkim:
            print(f"     {col(sel, C.CY)}  {col(t, C.DM)}")
    else:
        _warn("No common DKIM selectors found (not definitive)")
    print(); sep()
    _pause()


COMMON_LOCALS = [
    "admin", "info", "contact", "support", "sales", "hello",
    "security", "abuse", "noreply", "no-reply", "webmaster",
    "hostmaster", "postmaster", "billing", "hr", "jobs",
    "press", "media", "team", "office", "help",
]

NAME_PATTERNS = [
    "{first}", "{last}", "{first}.{last}", "{f}{last}",
    "{first}{l}", "{first}_{last}", "{f}.{last}",
]


def guess_emails(domain: str, names: List[str]) -> List[str]:
    """Generate candidate emails from first/last name pairs."""
    out = set()
    for local in COMMON_LOCALS:
        out.add(f"{local}@{domain}")
    for raw in names:
        parts = re.split(r"[\s,]+", raw.strip())
        parts = [p for p in parts if p]
        if not parts:
            continue
        if len(parts) == 1:
            first, last = parts[0].lower(), ""
        else:
            first, last = parts[0].lower(), parts[-1].lower()
        f = first[:1] if first else ""
        l = last[:1] if last else ""
        for pat in NAME_PATTERNS:
            try:
                local = pat.format(first=first, last=last, f=f, l=l)
            except Exception:
                continue
            local = re.sub(r"[^a-z0-9._+-]", "", local)
            if local and not local.endswith(".") and not local.startswith("."):
                out.add(f"{local}@{domain}")
    return sorted(out)


def action_pattern_guess():
    banner("Email Pattern Guesser")
    domain = clean_domain(_ask("Domain", "example.com"))
    if not domain:
        _err("No domain."); _pause(); return
    raw = _ask("Names (comma-separated first last)", "Jane Doe, John Smith")
    names = [x.strip() for x in raw.split(",") if x.strip()]
    emails = guess_emails(domain, names)
    _ok(f"Generated {len(emails)} candidate(s)")
    for e in emails[:MAX_SHOW]:
        print(f"     {col(e, C.WH)}")
    if len(emails) > MAX_SHOW:
        _warn(f"... +{len(emails)-MAX_SHOW} more")
    if _confirm("Export candidates?", default=True):
        REPORT_DIR.mkdir(exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out = REPORT_DIR / f"oemail_guess_{stamp}.txt"
        out.write_text("\n".join(emails) + "\n", encoding="utf-8")
        _ok(f"Saved → {out}")
    _pause()


def export_html(result, path: Path, domain: str = ""):
    emails = sorted(set(getattr(result, "emails", set()) or set()))
    subs = sorted(set(getattr(result, "subdomains", set()) or set()))
    rows_e = "".join(f"<li><code>{e}</code></li>" for e in emails)
    rows_s = "".join(f"<li><code>{s}</code></li>" for s in subs)
    html = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>{TOOL_NAME} report</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0b1220;color:#e6edf3;padding:24px}}
h1,h2{{color:#79c0ff}} code{{color:#7ee787}}
</style></head><body>
<h1>{TOOL_NAME} {VERSION}</h1>
<p>Domain: <code>{domain}</code> ·
Emails: {len(emails)} · Subdomains: {len(subs)}</p>
<h2>Emails</h2><ul>{rows_e or '<li>none</li>'}</ul>
<h2>Subdomains</h2><ul>{rows_s or '<li>none</li>'}</ul>
<footer><p>{DEV} · {SITE}</p></footer></body></html>"""
    path.write_text(html, encoding="utf-8")
    _ok(f"Saved → {path}")


def action_sandbox():
    banner("Offline Sandbox")
    print(col("  ┌─ OFFLINE SANDBOX SELF-TEST", C.YL, C.B))
    print()
    n = 0
    d = clean_domain("https://www.Example.COM/path")
    assert d == "example.com"
    _ok(f"clean_domain → {d}"); n += 1
    sample = "Contact us at security@example.com or admin [at] example [dot] com"
    emails = _extract_emails(sample)
    assert "security@example.com" in emails
    _ok(f"email extract: {sorted(emails)}"); n += 1
    guesses = guess_emails("example.com", ["Ada Lovelace"])
    assert "ada.lovelace@example.com" in guesses
    assert "admin@example.com" in guesses
    _ok(f"pattern guesser: {len(guesses)} candidates"); n += 1
    assert EMAIL_RE.search("a@b.co")
    _ok("EMAIL_RE OK"); n += 1
    # obfuscated
    ob = OBFUSCATED_RE.search("user [at] domain [dot] com")
    assert ob
    _ok("obfuscated email regex OK"); n += 1
    print(); sep()
    _ok(f"Sandbox passed ({n}/5). No network used.")
    sep(); _pause()
