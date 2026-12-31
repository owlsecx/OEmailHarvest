# ═══════════════════════════════════════════════════════════════
#  OPTIONAL DEPENDENCIES  (graceful fallback when not installed)
# ═══════════════════════════════════════════════════════════════
from __future__ import annotations

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    from bs4 import BeautifulSoup
    HAVE_DEPS = True
except ImportError:
    requests = HTTPAdapter = Retry = BeautifulSoup = None
    HAVE_DEPS = False

try:
    import dns.resolver
    import dns.exception
    HAVE_DNS = True
except ImportError:
    dns = None
    HAVE_DNS = False
