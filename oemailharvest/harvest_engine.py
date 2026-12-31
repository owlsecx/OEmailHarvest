from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
import time

from .colour_design_system import C, _dbg, _info, _warn, col, sep
from .domain_helpers import _filter_emails
from .http_session import _make_session
from .identity_constants import DEFAULT_RETRIES
from .osint_sources import SourceError

# ═══════════════════════════════════════════════════════════════
# HARVEST ENGINE
# ═══════════════════════════════════════════════════════════════


class HarvestResult:
    def __init__(self):
        self.emails     : set  = set()
        self.subdomains : set  = set()
        self.source_stats : dict = {}  # source → {emails, subs, elapsed, status}
        self._lock = threading.Lock()

    def merge(self, source_label: str, emails: set, subs: set,
              elapsed: float, status: str = "ok"):
        with self._lock:
            new_e = emails - self.emails
            new_s = subs   - self.subdomains
            self.emails.update(new_e)
            self.subdomains.update(new_s)
            self.source_stats[source_label] = {
                "new_emails":     len(new_e),
                "new_subdomains": len(new_s),
                "elapsed":        round(elapsed, 2),
                "status":         status,
            }

    def all_failed(self) -> bool:
        """True when nothing was found because no source worked."""
        return (not self.emails and not self.subdomains
                and all(s["status"] != "ok" for s in self.source_stats.values()))

    def filtered_emails(self, domain: str) -> set:
        return _filter_emails(self.emails, domain)


def harvest(
    domain:      str,
    selected:    list,       # list of (key, label, fn, kwargs)
    timeout:     int,
    retries:     int  = DEFAULT_RETRIES,
    max_workers: int  = 8,
) -> HarvestResult:

    result = HarvestResult()
    sess   = _make_session(retries=retries, timeout=timeout)

    def _run(label, fn, kwargs):
        t0 = time.time()
        error = ""
        try:
            e, s = fn(domain, sess, timeout, **kwargs)
        except SourceError as exc:
            e, s, error = exc.emails, exc.subs, str(exc)
        except Exception as exc:
            e, s, error = set(), set(), str(exc)
        elapsed = time.time() - t0
        result.merge(label, e, s, elapsed, f"error: {error}" if error else "ok")
        stat  = result.source_stats[label]
        parts = []
        if stat["new_emails"] or stat["new_subdomains"]:
            parts.append(col(f"+{stat['new_emails']} email(s)  "
                             f"+{stat['new_subdomains']} subdomain(s)", C.GR))
        if error:
            parts.append(col(f"failed: {error}", C.RD))
        status_s = "  ".join(parts) or col("nothing new", C.DM)

        print(
            f"  {col('[✘]', C.RD) if error else col('[✔]', C.GR)}"
            f"  {col(label, C.WH):<46}"
            f"  {status_s}"
            f"  {col(f'{elapsed:.1f}s', C.DM)}"
        )

    print()
    _info(f"Running {col(len(selected), C.CY)} source(s) — "
          f"timeout {col(str(timeout)+'s', C.YL)} each")
    sep()
    print()

    try:
        with ThreadPoolExecutor(max_workers=min(max_workers, len(selected))) as ex:
            futs = {
                ex.submit(_run, label, fn, kwargs): label
                for _, label, fn, kwargs in selected
            }
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception as exc:
                    _dbg(f"harvest future: {exc}")
    except KeyboardInterrupt:
        _warn("Harvest interrupted.")

    return result
