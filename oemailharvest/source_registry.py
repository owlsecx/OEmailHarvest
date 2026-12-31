from __future__ import annotations

from .osint_sources import source_alienvault, source_anubis, source_certspotter, source_crtsh, source_dns_brute, source_hackertarget, source_rapiddns, source_securitytrails, source_subdomaincenter, source_urlscan, source_wayback, source_webpage

# ═══════════════════════════════════════════════════════════════
# SOURCE REGISTRY
# ═══════════════════════════════════════════════════════════════


# (key, label, function, requires_key, enabled_by_default)
ALL_SOURCES = [
    ("1",  "crt.sh  (Certificate Transparency)",   source_crtsh,           False, True),
    ("2",  "HackerTarget API",                     source_hackertarget,    False, True),
    ("3",  "AlienVault OTX  (requires API key)",   source_alienvault,      True,  False),
    ("4",  "Cert Spotter  (Certificate Transp.)",  source_certspotter,     False, True),
    ("5",  "RapidDNS",                             source_rapiddns,        False, True),
    ("6",  "Homepage + crawl  (HTML extract)",     source_webpage,         False, True),
    ("7",  "subdomain.center",                     source_subdomaincenter, False, True),
    ("8",  "Wayback Machine  (CDX API)",           source_wayback,         False, True),
    ("9",  "AnubisDB",                             source_anubis,          False, True),
    ("10", "SecurityTrails  (requires API key)",   source_securitytrails,  True,  False),
    ("11", "urlscan.io  (public scans)",           source_urlscan,         False, True),
    ("12", "DNS Brute-force  (dnspython)",         source_dns_brute,       False, False),
]

# Where the keys of sources 3 and 10 may be kept instead of typing them
KEY_VARIABLES = {"3": "OTX_API_KEY", "10": "SECURITYTRAILS_API_KEY"}
