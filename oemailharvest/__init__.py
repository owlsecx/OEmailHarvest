# OEmailHarvest — Email & Subdomain OSINT
# Gathers emails and subdomains for a domain via passive OSINT sources
# (crt.sh, Cert Spotter, HackerTarget, RapidDNS, Wayback, AnubisDB,
# subdomain.center, urlscan.io, homepage HTML; OTX and SecurityTrails with
# a key) plus optional DNS brute-force and WHOIS. Enriches
# subdomains, audits MX/SPF/DMARC/DKIM, guesses email patterns, and
# exports TXT/JSON/CSV/HTML. Interactive menu + non-interactive CLI, with
# a TLS-verify option and an offline sandbox.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
