<h1 align="center">🦉 OEmailHarvest</h1>

<p align="center"><b>Email &amp; Subdomain OSINT</b><br/>
passive sources · DNS brute-force · WHOIS · MX/SPF/DMARC/DKIM audit · email pattern guesser</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OEmailHarvest/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED SECURITY TESTING / OSINT USE ONLY.** Collect intelligence only
> for domains you own or are permitted to assess. All sources are passive OSINT.

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems and data you own or have
> explicit written permission to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · standard-library core; optional `requests` / `beautifulsoup4` / `dnspython` for live queries.

OEmailHarvest gathers **emails** and **subdomains** for a domain through passive
OSINT: crt.sh, Cert Spotter, HackerTarget, RapidDNS, the Wayback Machine, AnubisDB,
subdomain.center, urlscan.io, the homepage — and AlienVault OTX and SecurityTrails with
a key — plus optional DNS brute-force and WHOIS. It enriches discovered subdomains,
audits how well the domain is protected against forged mail, guesses likely **email patterns** from names, and exports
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

- **Passive sources** — crt.sh, Cert Spotter, HackerTarget, RapidDNS, Wayback, AnubisDB, subdomain.center, urlscan.io, homepage with `security.txt` and contact pages; OTX and SecurityTrails with a key. A source that fails is shown as failed, never as "nothing found"
- **DNS brute-force** (optional `dnspython`), **WHOIS** lookup
- **Subdomain enrichment** (resolve / IP)
- **Email security audit** — MX, SPF (including the 10-lookup limit), DMARC (including inherited policies), DKIM, MTA-STS, TLS-RPT and BIMI, each with advice
- **Comparison** with an earlier report — new emails and subdomains
- **Email pattern guesser** from names
- Export: **HTML** (one self-contained page) **· TXT · JSON · CSV**
- TLS-verify toggle, **offline sandbox**
- Interactive menu TUI and a full non-interactive CLI

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Optional / third-party Python packages:** `bs4`, `dns`, `requests`, `urllib3`

## 📥 Install

```bash
git clone https://github.com/owlsecx/OEmailHarvest.git
cd OEmailHarvest
pip install .            # core: pattern guesser, sandbox
pip install '.[full]'    # + requests, beautifulsoup4 (harvest), dnspython (audit, brute-force)
# or: python3 -m oemailharvest
```

## 🚀 Usage

```bash
OEmailHarvest                                     # interactive menu
OEmailHarvest example.com --all --enrich           # harvest + enrich, all exports
OEmailHarvest example.com --sources 1,2,8 --json   # numbers: see the menu
OEmailHarvest example.com --brute --wordlist subs.txt
OEmailHarvest example.com -o report.html           # one file, format from its name
OEmailHarvest example.com --baseline last.json     # what is new (exit code 3)
OEmailHarvest --compare old.json new.json -o diff.html
OEmailHarvest example.com --audit -o audit.html    # email security (exit code 3 = problems)
OTX_API_KEY=… OEmailHarvest example.com --sources 3  # sources that need a key
OEmailHarvest example.com --guess "john doe,jane smith"
OEmailHarvest --sandbox                            # offline demo
```

## 🗂️ Project layout

A Python package (`oemailharvest/`): `logging_setup`, `colour_design_system`,
`deps` (optional third-party imports), `identity_constants`, `regex`, `banner`,
`http_session`, `domain_helpers`, `osint_sources`, `source_registry`,
`harvest_engine`, `dns_enrichment`, `display`, `compare`, `htmlkit`, `export_helpers`, `email_audit`,
`whois`, `action_harvest`, `action_whois_menu`, `help_screen`, `main_menu`,
`cli_mode` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OEmailHarvest/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
