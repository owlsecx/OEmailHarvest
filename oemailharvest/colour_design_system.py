from __future__ import annotations

import sys

from .logging_setup import log

# ═══════════════════════════════════════════════════════════════
# COLOUR / DESIGN SYSTEM
# ═══════════════════════════════════════════════════════════════


class C:
    CY  = "\033[96m"
    MG  = "\033[95m"
    GR  = "\033[92m"
    RD  = "\033[91m"
    YL  = "\033[93m"
    OR  = "\033[38;5;208m"
    DM  = "\033[2m"
    WH  = "\033[97m"
    BL  = "\033[94m"
    B   = "\033[1m"
    U   = "\033[4m"
    END = "\033[0m"

    @classmethod
    def disable(cls):
        for attr in ("CY","MG","GR","RD","YL","OR",
                     "DM","WH","BL","B","U","END"):
            setattr(cls, attr, "")

if not sys.stdout.isatty():
    C.disable()


def col(text, *codes):
    return "".join(codes) + str(text) + C.END

def _ok(m):   print(f"  {col('[+]', C.GR)}  {m}")
def _err(m):  print(f"  {col('[✘]', C.RD)}  {m}")
def _warn(m): print(f"  {col('[!]', C.OR)}  {m}")
def _info(m): print(f"  {col('[*]', C.CY)}  {m}")
def _dbg(m):  log.debug(m)
def sep():    print(col("  " + "─" * 66, C.CY))
def sep2():   print(col("  " + "═" * 66, C.YL))

def _ask(prompt: str, default: str = "") -> str:
    suffix = col(f" [{default}]", C.DM) if default else ""
    try:
        raw = input(
            col(f"  [>>] {prompt}", C.YL) +
            suffix +
            col(": ", C.YL)
        ).strip()
    except (EOFError, KeyboardInterrupt):
        raw = ""
    return raw if raw else default

def _confirm(prompt: str, default: bool = True) -> bool:
    yn  = "Y/n" if default else "y/N"
    raw = _ask(f"{prompt} ({yn})", "y" if default else "n").lower()
    return raw in ("y", "yes", "1")

def _pause():
    try:
        input(col("\n  [↩] Press Enter to return...", C.YL))
    except (EOFError, KeyboardInterrupt):
        pass
