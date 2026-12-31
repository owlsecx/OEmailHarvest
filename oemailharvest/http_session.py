from __future__ import annotations

import warnings

from .deps import HTTPAdapter, Retry, requests
from .identity_constants import DEFAULT_RETRIES, DEFAULT_TIMEOUT, UA, VERIFY_TLS

# ═══════════════════════════════════════════════════════════════
# HTTP SESSION (resilient)
# ═══════════════════════════════════════════════════════════════


def set_verify_tls(value: bool) -> None:
    """Turn TLS certificate checks on or off (--no-verify-tls)."""
    global VERIFY_TLS
    VERIFY_TLS = bool(value)
    if not VERIFY_TLS:
        warnings.filterwarnings("ignore", message="Unverified HTTPS request")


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
            raise_on_status  = False,
            respect_retry_after_header = False,  # it can ask for an hour
        )
    )
    sess.mount("https://", adapter)
    sess.mount("http://",  adapter)
    sess._default_timeout = timeout
    return sess
