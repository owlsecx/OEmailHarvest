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
  ║  │  3  AlienVault OTX  Passive DNS records                     ║
  ║  │  4  BufferOver.run  Passive DNS                             ║
  ║  │  5  RapidDNS        Subdomain search                        ║
  ║  │  6  Homepage        HTML + shallow crawl extraction         ║
  ║  │  7  DNSDumpster     Passive DNS HTML scrape                 ║
  ║  │  8  Wayback Machine CDX archived URLs                       ║
  ║  │  9  ThreatMiner     Passive DNS                             ║
  ║                                                                ║
  ║  ┌─ OPTIONAL SOURCES                                           ║
  ║  │  10 SecurityTrails  Requires free API key                   ║
  ║  │  11 Google Dork     Rate-limited, best-effort               ║
  ║  │  12 DNS Brute-force Requires: pip install dnspython         ║
  ║                                                                ║
  ║  ┌─ EXTRA FEATURES                                             ║
  ║  │  · Subdomain → IP resolution (enrichment)                   ║
  ║  │  · WHOIS / RDAP domain information                          ║
  ║  │  · Email security audit (MX/SPF/DMARC/DKIM)                 ║
  ║  │  · Pattern-based email guesser                              ║
  ║  │  · Offline sandbox self-test                                ║
  ║  │  · Obfuscated email detection ([at], (dot), etc.)           ║
  ║  │  · Resilient HTTP with retry + backoff                      ║
  ║                                                                ║
  ║  ┌─ EXPORT FORMATS                                             ║
  ║  │  TXT  · JSON  · CSV  — saved to oemailharvest_reports/      ║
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
