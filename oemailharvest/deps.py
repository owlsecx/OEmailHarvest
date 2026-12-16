# ═══════════════════════════════════════════════════════════════
#  OPTIONAL DEPENDENCIES  (graceful fallback when not installed)
# ═══════════════════════════════════════════════════════════════
from __future__ import annotations

requests = None
HTTPAdapter = None
Retry = None
BeautifulSoup = None
HAVE_DEPS = False

try:
    import requests as _requests
    from requests.adapters import HTTPAdapter as _HTTPAdapter
    from urllib3.util.retry import Retry as _Retry
    from bs4 import BeautifulSoup as _BeautifulSoup
    requests = _requests
    HTTPAdapter = _HTTPAdapter
    Retry = _Retry
    BeautifulSoup = _BeautifulSoup
    HAVE_DEPS = True
except ImportError:
    pass

dns = None
HAVE_DNS = False

try:
    import dns as _dns
    import dns.resolver  # noqa: F401
    import dns.exception  # noqa: F401
    dns = _dns
    HAVE_DNS = True
except ImportError:
    pass
