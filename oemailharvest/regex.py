from __future__ import annotations

import re

# ═══════════════════════════════════════════════════════════════
# REGEX
# ═══════════════════════════════════════════════════════════════


EMAIL_RE = re.compile(
    r"[a-zA-Z0-9._%+\-]{1,64}"
    r"@"
    r"[a-zA-Z0-9.\-]{1,253}"
    r"\.[a-zA-Z]{2,}",
    re.IGNORECASE,
)

# Obfuscated emails: user [at] domain [dot] com, user at domain dot com.
# A plain "at" only counts together with a spelled-out "dot"; otherwise
# "meet at noon. Thanks" would become an address.
OBF_AT  = r"\s*[\[({<]\s*(?:at|@)\s*[\])}>]\s*"
OBF_DOT = r"\s*[\[({<]\s*(?:dot|\.)\s*[\])}>]\s*"
_LOCAL  = r"[a-z0-9._%+\-]"
_LABEL  = r"[a-z0-9\-]+"

OBFUSCATED_RE = re.compile(
    rf"(?<!{_LOCAL}){_LOCAL}{{1,64}}(?:"
    rf"(?:{OBF_DOT}{_LOCAL}+)*{OBF_AT}{_LABEL}(?:(?:{OBF_DOT}|\.){_LABEL})+"
    rf"|\s+at\s+{_LABEL}(?:\s+dot\s+{_LABEL})+)",
    re.IGNORECASE,
)

HOST_RE = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9\-]{2,59})"
)

FILE_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "avif", "css", "js",
    "mjs", "json", "woff", "ttf", "eot", "mp4", "webm", "pdf", "html", "htm", "php",
    "asp", "xml", "txt",
}

# Whole host names only: not "www.example.com" inside "www.example.com.other.org"
SUBDOMAIN_TMPL = (
    r"(?<![a-zA-Z0-9_\-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{{0,61}}[a-zA-Z0-9])?\.)+{domain})"
    r"(?![a-zA-Z0-9_\-])(?!\.[a-zA-Z0-9])"
)
