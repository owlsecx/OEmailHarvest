from __future__ import annotations

from .colour_design_system import C, _err, _info, _warn, col, sep, sep2
from .harvest_engine import HarvestResult
from .identity_constants import MAX_SHOW

# ═══════════════════════════════════════════════════════════════
# DISPLAY
# ═══════════════════════════════════════════════════════════════


def print_results(domain: str, result: HarvestResult,
                  elapsed: float, enriched: dict = None):
    emails = sorted(result.filtered_emails(domain))
    subs   = sorted(result.subdomains)

    print()
    sep2()
    print()
    print(
        f"  {col('RESULTS', C.MG, C.B)}"
        f"  {col('—', C.DM)}"
        f"  {col(domain, C.WH, C.B)}"
    )
    print()

    # ── Emails ────────────────────────────────────────────────
    print(
        f"  {col('[+] EMAILS', C.GR, C.B)}"
        f"  {col(f'({len(emails)} found)', C.DM)}"
    )
    sep()
    if emails:
        for e in emails[:MAX_SHOW]:
            print(f"    {col('✉', C.GR)}  {e}")
        if len(emails) > MAX_SHOW:
            _info(f"… {len(emails) - MAX_SHOW} more (see report)")
    else:
        _warn("No emails found.")
    print()

    # ── Subdomains ────────────────────────────────────────────
    print(
        f"  {col('[+] SUBDOMAINS', C.CY, C.B)}"
        f"  {col(f'({len(subs)} found)', C.DM)}"
    )
    sep()
    if subs:
        for s in subs[:MAX_SHOW]:
            ip_s = ""
            if enriched and enriched.get(s):
                ip_s = col(f"  → {', '.join(enriched[s][:3])}", C.DM)
            print(f"    {col('⊕', C.CY)}  {col(s, C.WH)}{ip_s}")
        if len(subs) > MAX_SHOW:
            _info(f"… {len(subs) - MAX_SHOW} more (see report)")
    else:
        _warn("No subdomains found.")
    print()

    # ── Source breakdown ──────────────────────────────────────
    print(f"  {col('[*] SOURCE BREAKDOWN', C.YL, C.B)}")
    sep()
    for label, st in result.source_stats.items():
        e_s = col(f"+{st['new_emails']}e", C.GR)
        s_s = col(f"+{st['new_subdomains']}s", C.CY)
        t_s = col(f"{st['elapsed']}s", C.DM)
        ok  = col("✔", C.GR) if st["status"] == "ok" else col("✘", C.RD)
        err = "" if st["status"] == "ok" else f"  {col(st['status'], C.RD)}"
        print(f"    {ok}  {label:<44}  {e_s}  {s_s}  {t_s}{err}")
    print()
    if result.all_failed():
        _err("Every source failed — this does not mean the domain has nothing.")
        print()

    # ── Summary ───────────────────────────────────────────────
    sep2()
    _total = len(emails) + len(subs)
    print(f"  {col('Total emails    :', C.DM)}  {col(len(emails), C.GR, C.B)}")
    print(f"  {col('Total subdomains:', C.DM)}  {col(len(subs), C.CY, C.B)}")
    print(f"  {col('Grand total     :', C.DM)}  {col(_total, C.MG, C.B)}")
    print(f"  {col('Elapsed         :', C.DM)}  {col(f'{elapsed:.2f}s', C.YL)}")
    sep2()
    print()
