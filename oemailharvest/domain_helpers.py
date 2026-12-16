from __future__ import annotations

from urllib.parse import urlparse
import re

from .regex import EMAIL_RE, OBFUSCATED_RE, SUBDOMAIN_TMPL

# ═══════════════════════════════════════════════════════════════
# DOMAIN HELPERS
# ═══════════════════════════════════════════════════════════════


def clean_domain(raw: str) -> str:
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    parsed = urlparse(raw)
    return parsed.netloc.lower().lstrip("www.") if parsed.netloc else ""


def _subdomain_re(domain: str) -> re.Pattern:
    return re.compile(
        SUBDOMAIN_TMPL.format(domain=re.escape(domain)),
        re.IGNORECASE,
    )


def _extract_emails(text: str) -> set:
    found = set(EMAIL_RE.findall(text))
    # Attempt obfuscated recovery
    for m in OBFUSCATED_RE.finditer(text):
        fixed = (m.group()
                 .replace("[at]", "@").replace("(at)", "@").replace(" at ", "@")
                 .replace("[dot]", ".").replace("(dot)", ".").replace(" dot ", ".")
                 .replace(" ", ""))
        clean = EMAIL_RE.findall(fixed)
        found.update(clean)
    return found


def _extract_subdomains(text: str, domain: str, sub_re: re.Pattern) -> set:
    raw = set(sub_re.findall(text))
    cleaned = set()
    for s in raw:
        s = s.strip().strip(".").lower()
        if s.endswith(f".{domain}") or s == domain:
            cleaned.add(s)
    return cleaned


def _validate_email(email: str) -> bool:
    """Basic sanity check — not RFC-complete but filters garbage."""
    if len(email) > 254:
        return False
    parts = email.split("@")
    if len(parts) != 2:
        return False
    local, domain = parts
    if not local or not domain or len(local) > 64:
        return False
    if domain.count(".") < 1:
        return False
    return True


def _filter_emails(emails: set, domain: str) -> set:
    """Keep only emails that match the target domain or are valid."""
    return {e for e in emails if _validate_email(e)}
