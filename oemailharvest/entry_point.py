# ═══════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════
import sys

from .colour_design_system import C, col
from .identity_constants import DEV, SITE, TOOL_NAME
from .cli_mode import _cli
from .main_menu import main_menu


def main():
    if len(sys.argv) > 1:
        try:
            _cli()
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(0)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(col(
                f"\n\n  [!] {TOOL_NAME} interrupted.  {DEV}  ·  {SITE}\n",
                C.YL,
            ))
            sys.exit(0)
