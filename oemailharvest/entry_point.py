# ═══════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════
import signal
import threading
import atexit
import sys

from .colour_design_system import C, col
from .identity_constants import DEV, SITE, TOOL_NAME
from .cli_mode import _cli
from .main_menu import main_menu


def single_interrupt() -> None:
    """Make one Ctrl+C count once.

    A packaged program receives it twice, and the second one would break off
    the clean-up that the first one started."""
    armed = True

    def rearm():
        nonlocal armed
        armed = True

    def handler(signum, frame):
        nonlocal armed
        if not armed:           # the second one arrives while the first is raised
            return
        armed = False
        timer = threading.Timer(0.7, rearm)
        timer.daemon = True
        timer.start()
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, handler)
    atexit.register(signal.signal, signal.SIGINT, signal.SIG_IGN)


def main():
    single_interrupt()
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
