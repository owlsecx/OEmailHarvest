from __future__ import annotations

from .banner import banner
from .colour_design_system import C, _pause, col
from .identity_constants import VERSION

# ═══════════════════════════════════════════════════════════════
# HELP
# ═══════════════════════════════════════════════════════════════


HELP_TEXT = f"""
  ╔════════════════════════════════════════════════════════════════╗
  ║               OEmailHarvest {VERSION} — HELP                       ║
  ╠════════════════════════════════════════════════════════════════╣
  ║                                                                ║
  ║  ┌─ PURPOSE                                                    ║
  ║  │  Collect emails + subdomains for a target domain via OSINT. ║
  ║  │  Built for ORecon / Owl Security OS (Debian-based).         ║
  ║                                                                ║
  ║  ┌─ OSINT SOURCES (default)                                    ║
  ║  │  1  crt.sh          Certificate Transparency logs           ║
  ║  │  2  HackerTarget    Free subdomain lookup API               ║
  ║  │  4  Cert Spotter    Certificate Transparency logs           ║
  ║  │  5  RapidDNS        Subdomain search                        ║
  ║  │  6  Homepage        HTML, security.txt, contact pages       ║
  ║  │  7  subdomain.center  Names seen by crawlers                ║
  ║  │  8  Wayback Machine CDX archived URLs                       ║
  ║  │  9  AnubisDB        Collected subdomains                    ║
  ║  │  11 urlscan.io      Addresses in public website scans       ║
  ║                                                                ║
  ║  ┌─ OPTIONAL SOURCES                                           ║
  ║  │  3  AlienVault OTX  Free API key ($OTX_API_KEY)             ║
  ║  │  10 SecurityTrails  API key ($SECURITYTRAILS_API_KEY)       ║
  ║  │  12 DNS Brute-force Requires: pip install dnspython         ║
  ║                                                                ║
  ║  ┌─ EXTRA FEATURES                                             ║
  ║  │  · Subdomain → IP resolution (enrichment)                   ║
  ║  │  · WHOIS / RDAP domain information                          ║
  ║  │  · Email security audit: MX, SPF, DMARC, DKIM, MTA-STS,     ║
  ║  │    TLS-RPT and BIMI, with advice                            ║
  ║  │  · Comparison with an earlier report                        ║
  ║  │  · Pattern-based email guesser                              ║
  ║  │  · Offline sandbox self-test                                ║
  ║  │  · Obfuscated email detection ([at], (dot), etc.)           ║
  ║  │  · Resilient HTTP with retry + backoff                      ║
  ║                                                                ║
  ║  ┌─ EXPORT FORMATS                                             ║
  ║  │  TXT · JSON · CSV · HTML — saved to oemailharvest_reports/  ║
  ║                                                                ║
  ║  ┌─ REQUIREMENTS                                               ║
  ║  │  pip install requests beautifulsoup4                        ║
  ║  │  pip install dnspython      (for DNS brute-force)           ║
  ║                                                                ║
  ║  ┌─ IMPORTANT                                                  ║
  ║  │  Authorised OSINT testing only.                             ║
  ║  │  Respect rate limits. Some APIs may block aggressive use.   ║
  ║                                                                ║
  ╚════════════════════════════════════════════════════════════════╝
"""

def show_help():
    banner("Help")
    print(col(HELP_TEXT, C.CY))
    _pause()
