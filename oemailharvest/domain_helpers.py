from __future__ import annotations

from urllib.parse import unquote
import html
import re

from .regex import EMAIL_RE, FILE_EXTENSIONS, HOST_RE, OBF_AT, OBF_DOT, OBFUSCATED_RE, SUBDOMAIN_TMPL

# ═══════════════════════════════════════════════════════════════
# DOMAIN HELPERS
# ═══════════════════════════════════════════════════════════════


def clean_domain(raw: str) -> str:
    """Host name from a domain, URL or address; "" when it is not a domain."""
    host = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", raw.strip(), flags=re.IGNORECASE)
    host = re.split(r"[/?#\\]", host)[0].rsplit("@", 1)[-1].split(":")[0]
    host = host.lower().strip(".")
    if host.startswith("www.") and host.count(".") > 1:
        host = host[4:]
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    return host if len(host) <= 253 and HOST_RE.fullmatch(host) else ""


def _decode_text(text: str) -> str:
    """Undo \\u003e, &#64; and %2F escapes, which would stick to a name."""
    text = re.sub(
        r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})",
        lambda m: chr(int(m.group(1) or m.group(2), 16)), text,
    )
    return unquote(html.unescape(text))


def _subdomain_re(domain: str) -> re.Pattern:
    return re.compile(
        SUBDOMAIN_TMPL.format(domain=re.escape(domain)),
        re.IGNORECASE,
    )


def _extract_emails(text: str) -> set:
    text  = _decode_text(text)
    found = EMAIL_RE.findall(text)
    # Obfuscated addresses: user [at] domain [dot] com / user at domain dot com
    for m in OBFUSCATED_RE.finditer(text):
        fixed = re.sub(OBF_AT, "@", m.group(), flags=re.IGNORECASE)
        fixed = re.sub(OBF_DOT, ".", fixed, flags=re.IGNORECASE)
        fixed = re.sub(r"\s+at\s+", "@", fixed, flags=re.IGNORECASE)
        fixed = re.sub(r"\s+dot\s+", ".", fixed, flags=re.IGNORECASE)
        found += EMAIL_RE.findall(fixed)
    cleaned = {e.lstrip(".").lower() for e in found}
    return {e for e in cleaned if _validate_email(e)}


def _extract_subdomains(text: str, domain: str, sub_re: re.Pattern) -> set:
    return {s.lower() for s in sub_re.findall(_decode_text(text))}


def _validate_email(email: str) -> bool:
    """Basic sanity check — not RFC-complete but filters garbage."""
    if len(email) > 254:
        return False
    parts = email.split("@")
    if len(parts) != 2:
        return False
    local, domain = parts
    if not local or len(local) > 64:
        return False
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    if not HOST_RE.fullmatch(domain.lower()):
        return False
    # logo@2x.png, jquery@3.6.0.min.js … are file names
    return domain.rsplit(".", 1)[-1].lower() not in FILE_EXTENSIONS


def _filter_emails(emails: set, domain: str) -> set:
    """Keep only well-formed emails (any domain: contacts are often elsewhere)."""
    return {e for e in emails if _validate_email(e)}
