from __future__ import annotations

from pathlib import Path
import json

from .colour_design_system import C, _info, _ok, col
from .htmlkit import html_page, html_table, html_tiles
from .identity_constants import DEV, SITE, TOOL_NAME, VERSION

# ═══════════════════════════════════════════════════════════════
#  COMPARISON OF TWO HARVESTS
# ═══════════════════════════════════════════════════════════════

def load_harvest(path: str) -> dict:
    """Read a saved JSON report; raises OSError / ValueError."""
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ValueError(f"{path}: not valid JSON ({exc})")
    if (not isinstance(data, dict) or (data.get("meta") or {}).get("tool") != TOOL_NAME
            or not isinstance(data.get("emails"), list) or not isinstance(data.get("subdomains"), list)):
        raise ValueError(f"{path}: not an {TOOL_NAME} JSON report")
    return data


def compare_harvests(old: dict, new: dict) -> dict:
    """What appeared and what was not seen again."""
    hosts = lambda d: {s["subdomain"] for s in d["subdomains"]}
    failed = sorted(k for k, s in (new.get("source_breakdown") or {}).items() if s.get("status") != "ok")
    return {
        "new_emails":     sorted(set(new["emails"]) - set(old["emails"])),
        "new_subdomains": sorted(hosts(new) - hosts(old)),
        "gone_emails":     sorted(set(old["emails"]) - set(new["emails"])),
        "gone_subdomains": sorted(hosts(old) - hosts(new)),
        "failed_sources": failed,
    }


DIFF_TITLES = {"new_emails": "New emails", "new_subdomains": "New subdomains",
               "gone_emails": "Emails not seen again", "gone_subdomains": "Subdomains not seen again"}
GONE_NOTE = "these sources failed this time, so \"not seen again\" may only be their absence: "


def print_diff(diff: dict) -> None:
    for key, title in DIFF_TITLES.items():
        if diff[key]:
            print()
            print(col(f"  ┌─ {title.upper()} ({len(diff[key])})", C.YL, C.B))
            for name in diff[key]:
                print(f"    {col(name, C.GR if key.startswith('new') else C.DM)}")
    if not any(diff[k] for k in DIFF_TITLES):
        _ok("No differences.")
    if diff["failed_sources"]:
        _info("Note: " + GONE_NOTE + ", ".join(diff["failed_sources"]))


def diff_html(diff: dict, old: dict, new: dict) -> str:
    body = html_tiles([(t, len(diff[k]), "") for k, t in DIFF_TITLES.items()])
    for key, title in DIFF_TITLES.items():
        if diff[key]:
            body += f"<h2>{title}</h2>" + html_table([title], [[n] for n in diff[key]])
    if not any(diff[k] for k in DIFF_TITLES):
        body += "<h2>No differences</h2>"
    note = GONE_NOTE + ", ".join(diff["failed_sources"]) if diff["failed_sources"] else ""
    return html_page(TOOL_NAME, VERSION, f"{DEV} · {SITE}", "harvest comparison",
                     [("Domain", new["meta"].get("domain", "")), ("Old", old["meta"].get("date", "")),
                      ("New", new["meta"].get("date", ""))], body, note)
