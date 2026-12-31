from __future__ import annotations

from datetime import datetime
from pathlib import Path
import argparse
import json
import logging
import os
import sys
import time

from .deps import HAVE_DEPS
from .display import print_results
from .dns_enrichment import enrich_subdomains
from .domain_helpers import clean_domain
from .compare import compare_harvests, diff_html, load_harvest, print_diff
from .email_audit import action_email_security, action_sandbox, audit_html, guess_emails
from .export_helpers import OUTPUT_FILE, _do_export
from .harvest_engine import harvest
from .http_session import set_verify_tls
from .identity_constants import DEFAULT_RETRIES, DEFAULT_TIMEOUT, TOOL_NAME, VERSION
from .logging_setup import log
from .osint_sources import load_wordlist
from .source_registry import ALL_SOURCES, KEY_VARIABLES
from .whois import action_whois

# ═══════════════════════════════════════════════════════════════
# CLI / NON-INTERACTIVE MODE
# ═══════════════════════════════════════════════════════════════


def _write_output(text: str) -> None:
    path = OUTPUT_FILE["path"]
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        print(f"[✘] Could not save the report: {exc}", file=sys.stderr); sys.exit(1)
    print(f"  Saved → {path}")


def _finish_comparison(old: dict, new: dict, args) -> None:
    """Show or save what changed; exit code 3 = something new."""
    diff = compare_harvests(old, new)
    print_diff(diff)
    if args.output:
        _write_output(diff_html(diff, old, new))
    sys.exit(3 if diff["new_emails"] or diff["new_subdomains"] else 0)


def _cli():
    p = argparse.ArgumentParser(
        prog        = "oemailharvest",
        description = f"{TOOL_NAME} {VERSION} — Email & Subdomain OSINT",
    )
    p.add_argument("domain",        nargs="?", default="",
                   help="Target domain")
    p.add_argument("--sources",     default="A",
                   help="Source numbers 1-12 comma-separated, or A/F  (default: A)")
    p.add_argument("--timeout",     type=int, default=DEFAULT_TIMEOUT)
    p.add_argument("--retries",     type=int, default=DEFAULT_RETRIES)
    p.add_argument("--api-key-st",  default="",
                   help="SecurityTrails API key (or $SECURITYTRAILS_API_KEY)")
    p.add_argument("--api-key-otx", default="",
                   help="AlienVault OTX API key (or $OTX_API_KEY)")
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
    p.add_argument("-o", "--output", default="", metavar="FILE",
                   help="One report file; the format comes from its name "
                        "(.txt .json .csv .html)")
    p.add_argument("--baseline",    default="", metavar="OLD",
                   help="Compare this harvest with an earlier JSON report")
    p.add_argument("--compare",     nargs=2, metavar=("OLD", "NEW"),
                   help="Compare two JSON reports (exit 3 = something new)")
    p.add_argument("--audit",       action="store_true",
                   help="Email security audit (MX, SPF, DMARC, DKIM, MTA-STS, "
                        "TLS-RPT, BIMI); exit 3 = problems found")
    p.add_argument("--guess",       metavar="NAMES",
                   help="Comma-separated names for pattern guesser")
    p.add_argument("--sandbox",     action="store_true",
                   help="Offline self-test (no network)")
    p.add_argument("--version",     action="version", version=f"{TOOL_NAME} {VERSION}")
    p.add_argument("--no-verify-tls", action="store_true",
                   help="Disable TLS certificate verification")

    args = p.parse_args()

    kind = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    if args.output:
        allowed = ("html",) if args.compare or args.baseline else \
            ("html", "json") if args.audit else ("txt", "json", "csv", "html")
        if kind not in allowed:
            p.error("--output needs a name ending in " + " or ".join("." + k for k in allowed) + " here")
        if args.txt or args.json or args.csv or args.html or args.all:
            p.error("--output names one file; leave out --txt --json --csv --html --all")
        OUTPUT_FILE["path"] = Path(args.output).expanduser()
    if args.timeout < 1 or not 0 <= args.retries <= 10:
        p.error("--timeout must be at least 1 and --retries 0 to 10")

    if args.no_verify_tls:
        set_verify_tls(False)

    if args.verbose:
        log.setLevel(logging.DEBUG)

    if getattr(args, "sandbox", False):
        action_sandbox(pause=False)
        return

    try:
        baseline = load_harvest(args.baseline) if args.baseline else None
        if args.compare:
            old, new = (load_harvest(x) for x in args.compare)
            _finish_comparison(old, new, args)
    except (OSError, ValueError) as exc:
        print(f"[✘] {exc}", file=sys.stderr); sys.exit(1)

    domain = clean_domain(args.domain or "")

    if args.guess is not None:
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
        audit = action_email_security(domain, pause=False)
        if not audit:
            sys.exit(1)
        if args.output:
            _write_output(json.dumps(audit, indent=2, ensure_ascii=False) + "\n"
                          if kind == "json" else audit_html(audit))
        sys.exit(3 if any(c["status"] == "bad" for c in audit["checks"]) else 0)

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

    unknown = chosen_keys - {k for k, *_ in ALL_SOURCES} - {""}
    if unknown:
        print(f"[!] Unknown source(s) ignored: {', '.join(sorted(unknown))}"
              " (use numbers 1-12, A or F)", file=sys.stderr)

    wordlist = None
    if args.brute:
        chosen_keys.add("12")
    if args.wordlist:
        try:
            wordlist = load_wordlist(args.wordlist)
        except (OSError, ValueError) as exc:
            print(f"[✘] Cannot read the wordlist: {exc}", file=sys.stderr)
            sys.exit(1)

    selected = []
    for key, label, fn, req_key, _ in ALL_SOURCES:
        if key not in chosen_keys:
            continue
        kwargs = {}
        if key == "12":
            kwargs["wordlist"] = wordlist
        if req_key:
            option  = {"3": "otx", "10": "st"}[key]
            api_key = getattr(args, f"api_key_{option}") or os.environ.get(KEY_VARIABLES[key], "")
            if not api_key:
                print(f"[!] Skipping {label} - give its API key with --api-key-{option} "
                      f"or in ${KEY_VARIABLES[key]}", file=sys.stderr)
                continue
            kwargs["api_key"] = api_key
        selected.append((key, label, fn, kwargs))

    if not selected:
        print("[✘] No valid sources.", file=sys.stderr)
        sys.exit(1)

    t0     = time.time()
    result = harvest(domain, selected, args.timeout, args.retries)

    enriched = {}
    if args.enrich and result.subdomains:
        enriched = enrich_subdomains(result.subdomains)

    elapsed = time.time() - t0

    if args.whois:
        action_whois(domain)

    print_results(domain, result, elapsed, enriched)

    if baseline:
        now = {"meta": {"domain": domain, "date": datetime.now().isoformat()[:19]},
               "emails": sorted(result.filtered_emails(domain)),
               "subdomains": [{"subdomain": s} for s in result.subdomains],
               "source_breakdown": result.source_stats}
        if result.all_failed():
            sys.exit(1)
        _finish_comparison(baseline, now, args)

    do_txt  = args.txt  or args.all
    do_json = args.json or args.all
    do_csv  = args.csv  or args.all
    do_html = getattr(args, "html", False) or args.all
    if args.output:
        do_txt, do_json, do_csv, do_html = (kind == k for k in ("txt", "json", "csv", "html"))
    if not (do_txt or do_json or do_csv or do_html):
        do_txt = True  # default

    base = (
        f"oemailharvest_{domain.replace('.', '_')}_"
        f"{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    )
    _do_export(domain, result, enriched, elapsed,
               base, do_txt, do_json, do_csv, do_html)
    if result.all_failed():
        sys.exit(1)


# ═══════════════════════════════════════════════════════════════
