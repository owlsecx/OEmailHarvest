from __future__ import annotations

from datetime import datetime
from pathlib import Path
import csv
import json

from .colour_design_system import _err, _ok
from .harvest_engine import HarvestResult
from .identity_constants import DEV, REPORT_DIR, SITE, TOOL_NAME, VERSION

# ═══════════════════════════════════════════════════════════════
# EXPORT HELPERS
# ═══════════════════════════════════════════════════════════════


def _make_path(base: str, ext: str) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    return REPORT_DIR / f"{base}.{ext}"


def export_txt(domain: str, result: HarvestResult,
               enriched: dict, path: str, elapsed: float):
    emails = sorted(result.filtered_emails(domain))
    subs   = sorted(result.subdomains)
    lines  = [
        f"{TOOL_NAME} {VERSION}  ·  {DEV}  ·  {SITE}",
        "=" * 66,
        f"Domain   : {domain}",
        f"Date     : {datetime.now().isoformat()[:19]}",
        f"Elapsed  : {elapsed:.2f}s",
        f"Emails   : {len(emails)}",
        f"Subs     : {len(subs)}",
        "=" * 66,
        "",
        f"EMAILS ({len(emails)})",
        "-" * 40,
    ]
    lines += emails or ["(none)"]
    lines += ["", f"SUBDOMAINS ({len(subs)})", "-" * 40]
    for s in subs:
        ips = enriched.get(s, []) if enriched else []
        ip_s = f"  [{', '.join(ips[:3])}]" if ips else ""
        lines.append(f"{s}{ip_s}")
    if not subs:
        lines.append("(none)")
    lines += [
        "",
        "── SOURCE BREAKDOWN " + "─" * 45,
    ]
    for label, st in result.source_stats.items():
        lines.append(
            f"  {label:<44}  "
            f"+{st['new_emails']}e  "
            f"+{st['new_subdomains']}s  "
            f"{st['elapsed']}s  "
            f"{st['status']}"
        )
    lines += ["", "-" * 66, f"{TOOL_NAME}  ·  {DEV}  ·  {SITE}"]
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def export_json(domain: str, result: HarvestResult,
                enriched: dict, path: str, elapsed: float):
    emails = sorted(result.filtered_emails(domain))
    subs   = sorted(result.subdomains)
    data   = {
        "meta": {
            "tool":    TOOL_NAME,
            "version": VERSION,
            "dev":     DEV,
            "site":    SITE,
            "domain":  domain,
            "date":    datetime.now().isoformat()[:19],
            "elapsed": round(elapsed, 2),
        },
        "stats": {
            "emails":     len(emails),
            "subdomains": len(subs),
            "total":      len(emails) + len(subs),
        },
        "emails":     emails,
        "subdomains": [
            {
                "subdomain": s,
                "ips": enriched.get(s, []) if enriched else [],
            }
            for s in subs
        ],
        "source_breakdown": result.source_stats,
    }
    Path(path).write_text(
        json.dumps(data, indent=2, default=str),
        encoding="utf-8",
    )


def export_csv(domain: str, result: HarvestResult,
               enriched: dict, path: str):
    emails = sorted(result.filtered_emails(domain))
    subs   = sorted(result.subdomains)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["type", "value", "ip_addresses"])
        for e in emails:
            w.writerow(["email", e, ""])
        for s in subs:
            ips = ",".join(enriched.get(s, [])) if enriched else ""
            w.writerow(["subdomain", s, ips])


def _do_export(domain, result, enriched, elapsed,
               base, do_txt, do_json, do_csv, do_html=False):
    if do_txt:
        p = str(_make_path(base, "txt"))
        try:
            export_txt(domain, result, enriched, p, elapsed)
            _ok(f"TXT  → {p}")
        except Exception as e:
            _err(f"TXT failed: {e}")

    if do_json:
        p = str(_make_path(base, "json"))
        try:
            export_json(domain, result, enriched, p, elapsed)
            _ok(f"JSON → {p}")
        except Exception as e:
            _err(f"JSON failed: {e}")

    if do_csv:
        p = str(_make_path(base, "csv"))
        try:
            export_csv(domain, result, enriched, p)
            _ok(f"CSV  → {p}")
        except Exception as e:
            _err(f"CSV failed: {e}")
