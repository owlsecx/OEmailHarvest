from __future__ import annotations

from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from typing import List, Optional
import html
import re
import unicodedata

from .banner import banner
from .colour_design_system import C, _ask, _confirm, _dbg, _err, _info, _ok, _pause, _warn, col, sep
from .deps import HAVE_DEPS, HAVE_DNS, dns
from .domain_helpers import _extract_emails, _validate_email, clean_domain
from .compare import compare_harvests, diff_html, load_harvest, print_diff
from .htmlkit import html_chip, html_page, html_tiles
from .http_session import _make_session
from .identity_constants import DEV, MAX_SHOW, REPORT_DIR, SITE, TOOL_NAME, VERSION
from .regex import EMAIL_RE, OBFUSCATED_RE

# ═══════════════════════════════════════════════════════════════
# v2.0 — EMAIL SECURITY AUDIT / PATTERN GUESSER / SANDBOX / HTML
# ═══════════════════════════════════════════════════════════════


def _dns_records(name: str, rtype: str) -> Optional[list]:
    """Records of one type; [] = none exist, None = the lookup failed."""
    try:
        return list(dns.resolver.resolve(name, rtype))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception as exc:
        _dbg(f"{rtype} {name}: {exc}")
        return None


def _dns_txt(name: str) -> Optional[List[str]]:
    records = _dns_records(name, "TXT")
    if records is None:
        return None
    return [b"".join(r.strings).decode("utf-8", "replace") for r in records]


def _dns_mx(domain: str) -> Optional[List[str]]:
    records = _dns_records(domain, "MX")
    if records is None:
        return None
    return [f"{int(r.preference)} {str(r.exchange).rstrip('.')}".strip()
            for r in sorted(records, key=lambda r: int(r.preference))]


def _parent_domains(domain: str) -> List[str]:
    """shop.eu.example.com → eu.example.com, example.com"""
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(1, len(parts) - 1)]


def _spf_lookups(record: str, seen: set) -> int:
    """DNS lookups an SPF record costs a receiver; more than 10 is an error."""
    total = 0
    for term in record.lower().split()[1:]:
        term = term.lstrip("+-~?")
        name = re.split(r"[:/=]", term, maxsplit=1)[0]
        if name not in ("include", "redirect", "a", "mx", "ptr", "exists"):
            continue
        total += 1
        target = re.split(r"[:=]", term, maxsplit=1)[1] if name in ("include", "redirect") and re.search("[:=]", term) else ""
        if target and "%" not in target and target not in seen and total <= 30:
            seen.add(target)
            nested = next((t for t in _dns_txt(target) or [] if t.lower().startswith("v=spf1")), "")
            total += _spf_lookups(nested, seen)
    return total


def _mta_sts_policy(domain: str) -> dict:
    """The policy file that belongs to an MTA-STS record."""
    if not HAVE_DEPS:
        return {"error": "requests is not installed"}
    try:
        r = _make_session(retries=0).get(
            f"https://mta-sts.{domain}/.well-known/mta-sts.txt", timeout=10, allow_redirects=False)
    except Exception as exc:
        return {"error": type(exc).__name__}
    if r.status_code != 200:
        return {"error": f"HTTP {r.status_code}"}
    found: dict = {"mx": []}
    for line in r.text.splitlines():
        key, sep_, value = line.partition(":")
        if sep_:
            if key.strip() == "mx":
                found["mx"].append(value.strip())
            else:
                found[key.strip()] = value.strip()
    return found


def audit_domain(domain: str) -> Optional[dict]:
    """Check everything that protects a domain against forged mail.

    Returns {"domain", "checks": [...]}, or None when DNS does not work.
    Every check has name, status (good / warn / bad / info / failed), text,
    details (records) and advice."""
    checks: List[dict] = []

    def add(name: str, status: str, text: str, details=(), advice: str = ""):
        checks.append({"name": name, "status": status, "text": text,
                       "details": list(details), "advice": advice})

    mx, txt, dmarc = _dns_mx(domain), _dns_txt(domain), _dns_txt(f"_dmarc.{domain}")
    if mx is None and txt is None and dmarc is None:
        return None
    null_mx = mx == ["0"]

    # MX
    if mx is None:
        add("MX", "failed", "MX lookup failed — not checked")
    elif null_mx:
        add("MX", "good", "Null MX: this domain accepts no email")
    elif mx:
        add("MX", "info", f"MX records ({len(mx)})", mx)
    else:
        add("MX", "warn", "No MX records found", advice=(
            "If the domain receives no mail, say so with a null MX record: 0 ."))

    # SPF
    spf = [t for t in txt or [] if t.lower().startswith("v=spf1")]
    if txt is None:
        add("SPF", "failed", "SPF lookup failed — not checked")
    elif not spf:
        add("SPF", "bad", "No SPF TXT (v=spf1) on apex", advice=(
            "Publish v=spf1 with your senders and end it with -all; without mail use v=spf1 -all."))
    elif len(spf) > 1:
        add("SPF", "bad", f"SPF present, but {len(spf)} records: receivers treat that as an error", spf,
            "Merge them into one record.")
    else:
        ending  = re.search(r"([+\-~?]?)all\b", spf[0].lower())
        lookups = _spf_lookups(spf[0], {domain})
        problems = []
        if lookups > 10:
            problems.append(f"needs {lookups} DNS lookups, only 10 are allowed")
        if ending and ending.group(1) in ("", "+"):
            problems.append("+all lets everybody send in your name")
        elif not (ending and ending.group(1) in ("-", "~")) and "redirect=" not in spf[0].lower():
            problems.append("does not end with -all or ~all, so it stops nobody")
        add("SPF", "bad" if problems else "good",
            "SPF present" + (": " + "; ".join(problems) if problems else f" ({lookups} of 10 DNS lookups)"), spf,
            "Remove unused includes and end the record with -all or ~all." if problems else "")

    # DMARC, also inherited from the parent domain
    policies, where = [t for t in dmarc or [] if t.lower().startswith("v=dmarc1")], domain
    if not policies and dmarc is not None:
        for parent in _parent_domains(domain):
            policies = [t for t in _dns_txt(f"_dmarc.{parent}") or [] if t.lower().startswith("v=dmarc1")]
            if policies:
                where = parent
                break
    if dmarc is None:
        add("DMARC", "failed", "DMARC lookup failed — not checked")
    elif not policies:
        add("DMARC", "bad", "No DMARC record at _dmarc." + domain, advice=(
            "Start with v=DMARC1; p=none; rua=mailto:… , read the reports, then move to quarantine or reject."))
    elif len(policies) > 1:
        add("DMARC", "bad", f"DMARC present, but {len(policies)} records: receivers ignore them all", policies,
            "Keep one record.")
    else:
        tags = dict(re.findall(r"([a-z]+)\s*=\s*([^;]+)", policies[0].lower()))
        policy = (tags.get("sp") if where != domain else None) or tags.get("p", "none").strip()
        policy, share = policy.strip(), tags.get("pct", "100").strip()
        weak = policy not in ("quarantine", "reject")
        text = "DMARC present" + (f" (inherited from {where})" if where != domain else "") + f", policy={policy}"
        advice = []
        if weak:
            advice.append("p=none only watches; move to quarantine or reject when the reports are clean.")
        if share != "100":
            text += f" for {share}% of the mail"
            advice.append("Raise pct to 100.")
        if "rua" not in tags:
            advice.append("Add rua=mailto:… to receive reports.")
        add("DMARC", "warn" if weak or share != "100" else "good", text, policies, " ".join(advice))

    # DKIM: only common selector names can be tried from outside
    selectors = ["default", "google", "selector1", "selector2",
                 "k1", "k2", "k3", "s1", "s2", "mail", "dkim", "smtp", "mx",
                 "zoho", "protonmail", "protonmail2", "protonmail3",
                 "hostingermail-a", "hostingermail-b", "hostingermail-c",
                 "fm1", "fm2", "fm3", "mandrill", "everlytickey1", "pm", "20230601"]
    found, revoked, failed = [], [], 0
    with ThreadPoolExecutor(max_workers=9) as pool:
        answers = list(pool.map(lambda s: _dns_txt(f"{s}._domainkey.{domain}"), selectors))
    for sel, txts in zip(selectors, answers):
        failed += txts is None
        for t in txts or []:
            if re.search(r"(?:^|;)\s*(?:v\s*=\s*DKIM1|p\s*=)", t, re.IGNORECASE):
                empty = re.search(r"(?:^|;)\s*p\s*=\s*(?:;|$)", t)
                (revoked if empty else found).append(f"{sel}: {t[:100]}" + (" (revoked)" if empty else ""))
    if found or revoked:
        add("DKIM", "good" if found else "warn", f"DKIM selectors found: {len(found) + len(revoked)}", found + revoked)
    elif failed:
        add("DKIM", "failed", f"{failed} of {len(selectors)} DKIM lookups failed")
    else:
        add("DKIM", "info", "No common DKIM selectors found (not definitive)", advice=(
            "The selector name is in the DKIM-Signature header (s=) of a mail you sent."))

    # Transport security and reports only matter where mail is received
    if mx and not null_mx:
        sts = [t for t in _dns_txt(f"_mta-sts.{domain}") or [] if t.lower().startswith("v=stsv1")]
        if not sts:
            add("MTA-STS", "warn", "No MTA-STS: mail to you can be forced onto an unencrypted connection", advice=(
                "Publish _mta-sts and the policy file at https://mta-sts." + domain + "/.well-known/mta-sts.txt."))
        else:
            policy = _mta_sts_policy(domain)
            hosts  = [m.split(" ", 1)[-1].lower() for m in mx]
            missed = [h for h in hosts if not any(
                h == p.lower() or (p.startswith("*.") and h.partition(".")[2] == p[2:].lower())
                for p in policy.get("mx", []))]
            if policy.get("error"):
                add("MTA-STS", "bad", f"MTA-STS record without a usable policy file ({policy['error']})", sts)
            elif missed:
                add("MTA-STS", "bad", "MTA-STS policy does not list " + ", ".join(missed), sts,
                    "Senders that follow the policy will refuse to deliver to these servers.")
            else:
                mode = policy.get("mode", "?")
                add("MTA-STS", "good" if mode == "enforce" else "warn", f"MTA-STS present, mode={mode}", sts,
                    "" if mode == "enforce" else "Only mode: enforce protects the delivery.")
        rpt = [t for t in _dns_txt(f"_smtp._tls.{domain}") or [] if t.lower().startswith("v=tlsrptv1")]
        add("TLS-RPT", "good" if rpt else "info", "TLS-RPT present" if rpt else "No TLS-RPT record", rpt,
            "" if rpt else "It reports failed encrypted deliveries: _smtp._tls TXT v=TLSRPTv1; rua=mailto:…")
    bimi = [t for t in _dns_txt(f"default._bimi.{domain}") or [] if t.lower().startswith("v=bimi1")]
    add("BIMI", "info", "BIMI present" if bimi else "No BIMI record (logo in the inbox, optional)", bimi)
    return {"domain": domain, "checked": datetime.now().isoformat(timespec="seconds"), "checks": checks}


AUDIT_SEVERITY = {"good": "good", "info": "info", "warn": "medium", "bad": "high", "failed": "info"}


def audit_html(audit: dict) -> str:
    body = html_tiles([(title, sum(c["status"] == s for c in audit["checks"]), note) for s, title, note in (
        ("good", "In order", "checks"), ("warn", "Could be better", "checks"),
        ("bad", "Problems", "checks"), ("failed", "Not checked", "lookups failed"))])
    body += "<h2>Checks</h2>"
    for c in audit["checks"]:
        body += ('<div class="card" style="margin-bottom:10px">'
                 f"<b>{html.escape(c['name'])}</b> {html_chip(c['status'], AUDIT_SEVERITY[c['status']])} "
                 f"{html.escape(c['text'])}")
        if c["details"]:
            body += '<pre style="white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0 0">' + html.escape(
                "\n".join(c["details"])) + "</pre>"
        if c["advice"]:
            body += f"<p style=\"margin:8px 0 0\">→ {html.escape(c['advice'])}</p>"
        body += "</div>\n"
    return html_page(TOOL_NAME, VERSION, f"{DEV} · {SITE}", f"email security of {audit['domain']}",
                     [("Domain", audit["domain"]), ("Checked", audit["checked"])], body)


def action_email_security(domain: str = "", pause: bool = True) -> Optional[dict]:
    """Show the email security audit. None = nothing could be checked."""
    banner("Email Security Audit")
    if not domain:
        domain = clean_domain(_ask("Domain", "example.com"))
    if not domain:
        _err("Invalid domain.")
        if pause: _pause()
        return None
    if not HAVE_DNS:
        _err("The audit needs dnspython (pip install dnspython)")
        if pause: _pause()
        return None
    print(col(f"  ┌─ EMAIL SECURITY: {domain}", C.YL, C.B))
    print()
    audit = audit_domain(domain)
    if audit is None:
        _err("DNS lookups failed — nothing could be checked.")
        print(); sep()
        if pause: _pause()
        return None
    show = {"good": _ok, "info": _info, "warn": _warn, "bad": _err, "failed": _err}
    for c in audit["checks"]:
        show[c["status"]](f"{c['text']}")
        for line in c["details"]:
            print(f"     {col(line[:200], C.DM)}")
        if c["advice"]:
            print(f"     {col('→ ' + c['advice'], C.CY)}")
    print(); sep()
    if pause:
        if _confirm("Save as HTML?", default=False):
            try:
                REPORT_DIR.mkdir(parents=True, exist_ok=True)
                out = REPORT_DIR / f"oemail_audit_{domain}_{datetime.now():%Y%m%d_%H%M%S}.html"
                out.write_text(audit_html(audit), encoding="utf-8")
                _ok(f"Saved → {out}")
            except OSError as exc:
                _err(f"Could not save the report: {exc}")
        _pause()
    return audit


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
        # José Núñez → jose nunez
        plain = unicodedata.normalize("NFKD", raw)
        plain = "".join(c for c in plain if not unicodedata.combining(c))
        parts = [p.lower() for p in re.split(r"[\s,]+", plain) if p]
        if not parts:
            continue
        first = parts[0]
        last  = parts[-1] if len(parts) > 1 else ""
        for pat in NAME_PATTERNS:
            if not last and pat != "{first}":
                continue  # one-word name: nothing to combine
            local = pat.format(first=first, last=last, f=first[:1], l=last[:1])
            local = re.sub(r"[^a-z0-9._+-]", "", local)
            if re.search(r"[a-z0-9]", local) and _validate_email(f"{local}@{domain}"):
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


def action_compare():
    banner("Compare Two Harvests")
    _info("Both files are JSON reports saved by a harvest.")
    try:
        old, new = load_harvest(_ask("Older report")), load_harvest(_ask("Newer report"))
    except (OSError, ValueError) as exc:
        _err(str(exc)); _pause(); return
    diff = compare_harvests(old, new)
    print_diff(diff)
    if _confirm("Save as HTML?", default=False):
        try:
            REPORT_DIR.mkdir(parents=True, exist_ok=True)
            out = REPORT_DIR / f"oemail_compare_{datetime.now():%Y%m%d_%H%M%S}.html"
            out.write_text(diff_html(diff, old, new), encoding="utf-8")
            _ok(f"Saved → {out}")
        except OSError as exc:
            _err(f"Could not save the report: {exc}")
    _pause()


def action_sandbox(pause: bool = True):
    banner("Offline Sandbox")
    print(col("  ┌─ OFFLINE SANDBOX SELF-TEST", C.YL, C.B))
    print()
    n = 0
    d = clean_domain("https://www.Example.COM/path")
    assert d == "example.com"
    _ok(f"clean_domain → {d}"); n += 1
    sample = "Contact us at security@example.com or admin [at] example [dot] com"
    emails = _extract_emails(sample)
    assert emails == {"security@example.com", "admin@example.com"}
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
    sep()
    if pause: _pause()
