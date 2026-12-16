<h1 align="center">🦉 OEmailHarvest</h1>

<p align="center"><b>Email &amp; Subdomain OSINT</b><br/>
passive sources · DNS brute-force · WHOIS · MX/SPF/DMARC/DKIM audit · email pattern guesser</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OEmailHarvest/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Collect intelligence only for domains you own or are permitted to assess. All sources are passive OSINT. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · standard-library core; optional `requests` / `beautifulsoup4` / `dnspython` for live queries.

OEmailHarvest gathers **emails** and **subdomains** for a domain through passive
OSINT: crt.sh, HackerTarget, AlienVault OTX, BufferOver, RapidDNS, the Wayback
Machine, DNSDumpster, SecurityTrails (with a key), ThreatCrowd, homepage HTML,
and a search-engine dork simulation — plus optional DNS brute-force and WHOIS.
It enriches discovered subdomains, audits the domain's **MX / SPF / DMARC /
DKIM** posture, guesses likely **email patterns** from names, and exports
results to TXT, JSON, CSV and HTML. Runs as an interactive menu or a
non-interactive CLI, with a TLS-verify toggle and an offline sandbox.

## 💭 Why I built this

Recon means juggling a dozen OSINT sites, each with its own quirks and rate
limits, then stitching the results together by hand. I wanted one tool that
queries all the good passive sources at once, dedups and validates what comes
back, enriches the subdomains, and — because email is the real attack surface —
also audits SPF/DMARC/DKIM and guesses the org's email pattern. It degrades
gracefully with no third-party deps installed, and ships an offline sandbox so
you can see the workflow without touching the network.

## ✨ Features

- **Passive sources** — crt.sh, HackerTarget, OTX, BufferOver, RapidDNS, Wayback, DNSDumpster, SecurityTrails, ThreatCrowd, homepage HTML, dork simulation
- **DNS brute-force** (optional `dnspython`), **WHOIS** lookup
- **Subdomain enrichment** (resolve / IP)
- **Email security audit** — MX / SPF / DMARC / DKIM
- **Email pattern guesser** from names
- Export: **TXT · JSON · CSV · HTML**
- TLS-verify toggle, **offline sandbox**
- Interactive menu TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only
- Optional (`pip install .[full]`): `requests`, `beautifulsoup4`, `dnspython`

## 📥 Install

```bash
git clone https://github.com/owlsecx/OEmailHarvest.git
cd OEmailHarvest
pip install .            # core (stdlib only)
pip install '.[full]'    # + requests, beautifulsoup4, dnspython for live queries
# or: python3 -m oemailharvest
```

## 🚀 Usage

```bash
OEmailHarvest                                     # interactive menu
OEmailHarvest example.com --all --enrich           # harvest + enrich, all exports
OEmailHarvest example.com --sources crtsh,otx --json
OEmailHarvest example.com --brute --wordlist subs.txt
OEmailHarvest example.com --audit                  # MX/SPF/DMARC/DKIM
OEmailHarvest example.com --guess "john doe,jane smith"
OEmailHarvest --sandbox                            # offline demo
```

## 🗂️ Project layout

A Python package (`oemailharvest/`): `logging_setup`, `colour_design_system`,
`deps` (optional third-party imports), `identity_constants`, `regex`, `banner`,
`http_session`, `domain_helpers`, `osint_sources`, `source_registry`,
`harvest_engine`, `dns_enrichment`, `display`, `export_helpers`, `email_audit`,
`whois`, `action_harvest`, `action_whois_menu`, `help_screen`, `main_menu`,
`cli_mode` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
