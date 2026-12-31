from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
import threading

# ═══════════════════════════════════════════════════════════════
# DNS ENRICHMENT
# ═══════════════════════════════════════════════════════════════


def enrich_subdomains(subs: set, timeout: int = 5) -> dict:
    """
    Resolve each subdomain → IP(s) using system resolver.
    Returns dict: {subdomain: [ip, ...] or []}
    """
    resolved = {}
    lock     = threading.Lock()

    def _resolve(sub):
        try:
            ips = sorted({r[4][0] for r in socket.getaddrinfo(sub, None)})
            with lock:
                resolved[sub] = ips
        except Exception:
            with lock:
                resolved[sub] = []

    with ThreadPoolExecutor(max_workers=40) as ex:
        futs = [ex.submit(_resolve, s) for s in subs]
        for f in as_completed(futs):
            try:
                f.result()
            except Exception:
                pass

    return resolved
