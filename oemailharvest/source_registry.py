from __future__ import annotations

from .osint_sources import source_alienvault, source_bufferover, source_crtsh, source_dns_brute, source_dnsdumpster, source_google_dork, source_hackertarget, source_rapiddns, source_securitytrails, source_threatcrowd, source_wayback, source_webpage

# ═══════════════════════════════════════════════════════════════
# SOURCE REGISTRY
# ═══════════════════════════════════════════════════════════════


# (key, label, function, requires_key, enabled_by_default)
ALL_SOURCES = [
    ("1",  "crt.sh  (Certificate Transparency)",  source_crtsh,          False, True),
    ("2",  "HackerTarget API",                     source_hackertarget,   False, True),
    ("3",  "AlienVault OTX  (passive DNS)",        source_alienvault,     False, True),
    ("4",  "BufferOver.run  (passive DNS)",        source_bufferover,     False, True),
    ("5",  "RapidDNS",                             source_rapiddns,       False, True),
    ("6",  "Homepage + crawl  (HTML extract)",     source_webpage,        False, True),
    ("7",  "DNSDumpster  (HTML scrape)",           source_dnsdumpster,    False, True),
    ("8",  "Wayback Machine  (CDX API)",           source_wayback,        False, True),
    ("9",  "ThreatMiner  (passive DNS)",           source_threatcrowd,    False, True),
    ("10", "SecurityTrails  (requires API key)",   source_securitytrails, True,  False),
    ("11", "Google Dork  (rate-limited)",          source_google_dork,    False, False),
    ("12", "DNS Brute-force  (dnspython)",         source_dns_brute,      False, False),
]
