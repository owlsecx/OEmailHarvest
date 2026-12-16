# OEmailHarvest — Email & Subdomain OSINT
# Gathers emails and subdomains for a domain via passive OSINT sources
# (crt.sh, HackerTarget, AlienVault OTX, BufferOver, RapidDNS, Wayback,
# DNSDumpster, SecurityTrails, ThreatCrowd, homepage HTML, search-engine
# dork simulation) plus optional DNS brute-force and WHOIS. Enriches
# subdomains, audits MX/SPF/DMARC/DKIM, guesses email patterns, and
# exports TXT/JSON/CSV/HTML. Interactive menu + non-interactive CLI, with
# a TLS-verify option and an offline sandbox. Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
