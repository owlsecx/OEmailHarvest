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

# Matches obfuscated emails: user [at] domain [dot] com
OBFUSCATED_RE = re.compile(
    r"[a-zA-Z0-9._%+\-]{1,64}"
    r"\s*[\[(]?\s*(?:at|@)\s*[\])]?\s*"
    r"[a-zA-Z0-9.\-]{1,253}"
    r"\s*[\[(]?\s*(?:dot|\.)\s*[\])]?\s*"
    r"[a-zA-Z]{2,}",
    re.IGNORECASE,
)

SUBDOMAIN_TMPL = r"(?:^|[^a-zA-Z0-9\-])((?:[a-zA-Z0-9\-]+\.)+{domain})"
