from __future__ import annotations

from .deps import HTTPAdapter, Retry, requests
from .identity_constants import DEFAULT_RETRIES, DEFAULT_TIMEOUT, UA, VERIFY_TLS

# ═══════════════════════════════════════════════════════════════
# HTTP SESSION (resilient)
# ═══════════════════════════════════════════════════════════════


def _make_session(retries: int = DEFAULT_RETRIES,
                  timeout: int = DEFAULT_TIMEOUT) -> "requests.Session":
    sess = requests.Session()
    sess.headers.update({"User-Agent": UA})
    sess.verify = VERIFY_TLS
    adapter = HTTPAdapter(
        max_retries=Retry(
            total            = retries,
            backoff_factor   = 0.5,
            status_forcelist = {429, 500, 502, 503, 504},
            allowed_methods  = {"GET", "POST"},
        )
    )
    sess.mount("https://", adapter)
    sess.mount("http://",  adapter)
    sess._default_timeout = timeout
    return sess
