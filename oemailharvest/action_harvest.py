from __future__ import annotations

from datetime import datetime
import os
import time

from .banner import banner
from .colour_design_system import C, _ask, _confirm, _err, _info, _ok, _pause, _warn, col, sep
from .deps import HAVE_DEPS, HAVE_DNS
from .display import print_results
from .dns_enrichment import enrich_subdomains
from .domain_helpers import clean_domain
from .export_helpers import _do_export
from .harvest_engine import harvest
from .osint_sources import load_wordlist
from .source_registry import ALL_SOURCES, KEY_VARIABLES
from .whois import action_whois

# ═══════════════════════════════════════════════════════════════
# ACTION — HARVEST
# ═══════════════════════════════════════════════════════════════


def action_harvest():
    banner("Email & Subdomain Harvest")

    if not HAVE_DEPS:
        _err("Missing required dependencies.")
        _info("Run:  pip install requests beautifulsoup4")
        _pause(); return

    # ── Target ───────────────────────────────────────────────
    raw    = _ask("Target domain", "example.com")
    domain = clean_domain(raw)
    if not domain:
        _err("Invalid domain."); _pause(); return

    # ── Source selection ─────────────────────────────────────
    print()
    print(col("  ┌─ OSINT SOURCES", C.YL, C.B))
    print()
    for key, label, _, req_key, default in ALL_SOURCES:
        key_s  = col(f"[{key:>2}]", C.GR)
        lbl_s  = col(label, C.WH)
        tag    = ""
        if req_key: tag += col("  [key required]", C.OR)
        if not default: tag += col("  [opt-in]", C.DM)
        print(f"  {key_s}  {lbl_s}{tag}")
    print()
    print(f"  {col('[A]', C.CY)}  All default sources (no key, no opt-in)")
    print(f"  {col('[F]', C.CY)}  All sources including optional")
    print()

    src_raw = _ask("Select (e.g. 1,3,5 or A or F)", "A").upper()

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
            api_key = os.environ.get(KEY_VARIABLES[key], "") or _ask(
                f"API key for {label} (blank to skip)", "")
            if not api_key:
                _warn(f"Skipping {label} — no API key.")
                continue
            kwargs["api_key"] = api_key
        selected.append((key, label, fn, kwargs))

    unknown = chosen_keys - {k for k, *_ in ALL_SOURCES} - {""}
    if unknown:
        _warn(f"Unknown source(s) ignored: {', '.join(sorted(unknown))}")
    if not selected:
        _err("No valid sources selected."); _pause(); return

    # ── Settings ─────────────────────────────────────────────
    print()
    print(col("  ┌─ SETTINGS", C.YL, C.B))
    try:
        timeout  = int(_ask("Timeout per source (s)", "20"))
        timeout  = max(5, min(timeout, 120))
        retries  = int(_ask("HTTP retries", "2"))
        retries  = max(0, min(retries, 5))
    except ValueError:
        timeout, retries = 20, 2

    do_enrich = _confirm("Resolve subdomains → IPs?", default=False)

    do_brute = "12" in chosen_keys
    wordlist = None
    if HAVE_DNS:
        do_brute = do_brute or _confirm("DNS brute-force?", default=False)
        while do_brute:
            brute_path = _ask("Wordlist path (blank = built-in)", "")
            if not brute_path:
                break
            try:
                wordlist = load_wordlist(brute_path)
                break
            except (OSError, ValueError) as exc:
                _err(f"Cannot read the wordlist: {exc}")
        if do_brute:
            selected = [s for s in selected if s[0] != "12"] + [
                (key, label, fn, {"wordlist": wordlist})
                for key, label, fn, *_ in ALL_SOURCES if key == "12"]

    # ── Summary ──────────────────────────────────────────────
    print()
    sep()
    _info(f"Domain   : {col(domain, C.WH, C.B)}")
    _info(f"Sources  : {col(len(selected), C.CY)}")
    _info(f"Timeout  : {col(str(timeout)+'s', C.DM)}")
    _info(f"Retries  : {col(retries, C.DM)}")
    _info(f"Enrich   : {col('yes', C.GR) if do_enrich else col('no', C.DM)}")
    if do_brute:
        _info(f"Brute-force : {col('yes', C.GR)}")
    sep()
    print()

    # ── Run harvest ──────────────────────────────────────────
    t0 = time.time()
    try:
        result = harvest(domain, selected, timeout, retries)
    except KeyboardInterrupt:
        _warn("Interrupted."); _pause(); return
    elapsed = time.time() - t0

    # ── Enrichment ───────────────────────────────────────────
    enriched = {}
    if do_enrich and result.subdomains:
        _info(f"Resolving {len(result.subdomains)} subdomains...")
        enriched = enrich_subdomains(result.subdomains)
        resolved = sum(1 for v in enriched.values() if v)
        _ok(f"Resolved {col(resolved, C.GR)} / {len(enriched)} subdomains")

    # ── WHOIS ────────────────────────────────────────────────
    if _confirm("Run WHOIS on domain?", default=False):
        action_whois(domain)

    # ── Results display ──────────────────────────────────────
    print_results(domain, result, elapsed, enriched)

    if not result.emails and not result.subdomains:
        _warn("No results found."); _pause(); return

    # ── Export ───────────────────────────────────────────────
    print(col("  ┌─ EXPORT", C.YL, C.B))
    print(f"  {col('[T]', C.GR)}  TXT")
    print(f"  {col('[J]', C.GR)}  JSON")
    print(f"  {col('[C]', C.GR)}  CSV")
    print(f"  {col('[H]', C.GR)}  HTML")
    print(f"  {col('[A]', C.GR)}  All formats  (default)")
    print(f"  {col('[N]', C.DM)}  Skip")
    print()

    exp = _ask("Export format", "A").upper()
    while exp not in ("T", "J", "C", "H", "A", "N"):
        _warn("Choose one of T, J, C, H, A or N.")
        exp = _ask("Export format", "A").upper()
    if exp != "N":
        base = (
            f"oemailharvest_{domain.replace('.', '_')}_"
            f"{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        )
        do_txt  = exp in ("T", "A")
        do_json = exp in ("J", "A")
        do_csv  = exp in ("C", "A")
        do_html = exp in ("H", "A")
        print()
        _do_export(domain, result, enriched, elapsed,
                   base, do_txt, do_json, do_csv, do_html)

    _pause()
