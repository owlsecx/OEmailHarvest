from __future__ import annotations

from datetime import datetime
from pathlib import Path
import argparse
import logging
import sys
import time

from .deps import HAVE_DEPS, HAVE_DNS
from .display import print_results
from .dns_enrichment import enrich_subdomains
from .domain_helpers import clean_domain
from .email_audit import action_email_security, action_sandbox, guess_emails
from .export_helpers import _do_export
from .harvest_engine import harvest
from .identity_constants import DEFAULT_RETRIES, DEFAULT_TIMEOUT, TOOL_NAME, VERSION
from .logging_setup import log
from .osint_sources import source_dns_brute
from .source_registry import ALL_SOURCES
from .whois import action_whois

# ═══════════════════════════════════════════════════════════════
# CLI / NON-INTERACTIVE MODE
# ═══════════════════════════════════════════════════════════════


def _cli():
    p = argparse.ArgumentParser(
        prog        = "oemailharvest",
        description = f"{TOOL_NAME} {VERSION} — Email & Subdomain OSINT",
    )
    p.add_argument("domain",        nargs="?", default="",
                   help="Target domain")
    p.add_argument("--sources",     default="A",
                   help="Source keys comma-separated or A/F  (default: A)")
    p.add_argument("--timeout",     type=int, default=DEFAULT_TIMEOUT)
    p.add_argument("--retries",     type=int, default=DEFAULT_RETRIES)
    p.add_argument("--api-key-st",  default="",
                   help="SecurityTrails API key")
    p.add_argument("--enrich",      action="store_true",
                   help="Resolve subdomains to IPs")
    p.add_argument("--brute",       action="store_true",
                   help="DNS brute-force (requires dnspython)")
    p.add_argument("--wordlist",    default="",
                   help="Path to brute-force wordlist")
    p.add_argument("--txt",         action="store_true")
    p.add_argument("--json",        action="store_true")
    p.add_argument("--csv",         action="store_true")
    p.add_argument("--all",         action="store_true",
                   help="Export all formats")
    p.add_argument("--whois",       action="store_true",
                   help="Show WHOIS info")
    p.add_argument("--verbose",     action="store_true")
    p.add_argument("--html",        action="store_true",
                   help="Export HTML report")
    p.add_argument("--audit",       action="store_true",
                   help="Email security audit (MX/SPF/DMARC/DKIM)")
    p.add_argument("--guess",       metavar="NAMES",
                   help="Comma-separated names for pattern guesser")
    p.add_argument("--sandbox",     action="store_true",
                   help="Offline self-test (no network)")
    p.add_argument("--no-verify-tls", action="store_true",
                   help="Disable TLS certificate verification")

    args = p.parse_args()

    global VERIFY_TLS
    if getattr(args, "no_verify_tls", False):
        VERIFY_TLS = False

    if args.verbose:
        log.setLevel(logging.DEBUG)

    if getattr(args, "sandbox", False):
        action_sandbox()
        return

    domain = clean_domain(args.domain or "")

    if getattr(args, "guess", None):
        if not domain:
            print("[✘] domain required for --guess", file=sys.stderr); sys.exit(1)
        names = [x.strip() for x in args.guess.split(",") if x.strip()]
        emails = guess_emails(domain, names)
        for e in emails:
            print(e)
        return

    if getattr(args, "audit", False):
        if not domain:
            print("[✘] domain required for --audit", file=sys.stderr); sys.exit(1)
        action_email_security(domain)
        return

    if not domain:
        print(f"[✘] Invalid domain: {args.domain}", file=sys.stderr)
        sys.exit(1)

    if not HAVE_DEPS:
        print("[✘] Missing deps: pip install requests beautifulsoup4",
              file=sys.stderr)
        sys.exit(1)

    src_raw = args.sources.upper()
    if src_raw == "A":
        chosen_keys = {k for k, *_, d in ALL_SOURCES if d}
    elif src_raw == "F":
        chosen_keys = {k for k, *_ in ALL_SOURCES}
    else:
        chosen_keys = {k.strip() for k in src_raw.split(",")}

    selected = []
    for key, label, fn, req_key, _ in ALL_SOURCES:
        if key not in chosen_keys:
            continue
        kwargs = {}
        if req_key:
            if not args.api_key_st:
                continue
            kwargs["api_key"] = args.api_key_st
        selected.append((key, label, fn, kwargs))

    if not selected:
        print("[✘] No valid sources.", file=sys.stderr)
        sys.exit(1)

    t0     = time.time()
    result = harvest(domain, selected, args.timeout, args.retries)

    if args.brute and HAVE_DNS:
        wordlist = None
        if args.wordlist and Path(args.wordlist).exists():
            wordlist = [
                l.strip() for l in
                Path(args.wordlist).read_text().splitlines()
                if l.strip() and not l.startswith("#")
            ]
        _, brute_subs = source_dns_brute(domain, None, args.timeout, wordlist)
        result.subdomains.update(brute_subs)

    enriched = {}
    if args.enrich and result.subdomains:
        enriched = enrich_subdomains(result.subdomains)

    elapsed = time.time() - t0

    if args.whois:
        action_whois(domain)

    print_results(domain, result, elapsed, enriched)

    do_txt  = args.txt  or args.all
    do_json = args.json or args.all
    do_csv  = args.csv  or args.all
    do_html = getattr(args, "html", False) or args.all
    if not (do_txt or do_json or do_csv or do_html):
        do_txt = True  # default

    base = (
        f"oemailharvest_{domain.replace('.', '_')}_"
        f"{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    )
    _do_export(domain, result, enriched, elapsed,
               base, do_txt, do_json, do_csv, do_html)


# ═══════════════════════════════════════════════════════════════
