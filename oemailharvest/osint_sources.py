from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urljoin, urlparse
import re
import secrets
import threading

from .colour_design_system import _dbg
from .deps import BeautifulSoup, HAVE_DNS, dns, requests
from .domain_helpers import _extract_emails, _extract_subdomains, _subdomain_re
from .identity_constants import MAX_BRUTE_THREADS

# ═══════════════════════════════════════════════════════════════
# OSINT SOURCE FUNCTIONS
# ═══════════════════════════════════════════════════════════════


# Each source returns (emails: set, subdomains: set)

class SourceError(Exception):
    """A source failed; carries whatever it had collected before that."""

    def __init__(self, message: str, emails: set = None, subs: set = None):
        super().__init__(message)
        self.emails = emails or set()
        self.subs   = subs or set()


def _finish(emails: set, subs: set, errors: list) -> tuple:
    if errors:
        raise SourceError("; ".join(dict.fromkeys(errors)), emails, subs)
    return emails, subs


def _reason(exc: Exception) -> str:
    """Short, readable reason for a failed request."""
    if isinstance(exc, SourceError):
        return str(exc)
    if "timed out" in str(exc):
        return "timed out"
    if isinstance(exc, requests.exceptions.SSLError):
        return "TLS certificate error"
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "cannot connect"
    if isinstance(exc, ValueError):
        return "unexpected answer (not JSON)"
    return f"{type(exc).__name__}: {exc}"[:120]


def _get_ok(sess, url: str, timeout: int, **kwargs):
    """GET that treats every status but 200 as a failure."""
    r = sess.get(url, timeout=timeout, **kwargs)
    if r.status_code != 200:
        note = {401: " (login required)", 403: " (access refused)",
                429: " (rate limit)"}.get(r.status_code, "")
        raise SourceError(f"HTTP {r.status_code}{note}")
    return r


def _get_page(sess, url: str, timeout: int) -> tuple:
    """(final URL, text) of a page; downloads and other binaries give ""."""
    with sess.get(url, timeout=timeout, stream=True) as r:
        kind = r.headers.get("Content-Type", "text/html").lower()
        if not any(k in kind for k in ("text", "html", "xml", "json", "javascript")):
            return r.url, ""
        data = b""
        for chunk in r.iter_content(65536):
            data += chunk
            if len(data) > 5_000_000:
                break
        try:
            return r.url, data.decode(r.encoding or "utf-8", "replace")
        except LookupError:
            return r.url, data.decode("utf-8", "replace")


def source_crtsh(domain: str, sess, timeout: int) -> tuple:
    """crt.sh — Certificate Transparency logs (JSON API)."""
    emails = set()
    subs   = set()
    errors = []
    sub_re = _subdomain_re(domain)
    urls   = [
        f"https://crt.sh/?q=%25.{domain}&output=json",
        f"https://crt.sh/?q={domain}&output=json",
    ]
    for url in urls:
        try:
            for entry in _get_ok(sess, url, timeout).json():
                for field in ("name_value", "common_name"):
                    val = entry.get(field) or ""
                    subs.update(_extract_subdomains(val, domain, sub_re))
                    emails.update(_extract_emails(val))
        except Exception as exc:
            _dbg(f"crtsh: {exc}")
            errors.append(_reason(exc))
    return _finish(emails, subs, errors)


def source_hackertarget(domain: str, sess, timeout: int) -> tuple:
    """HackerTarget free hostsearch API."""
    emails = set()
    subs   = set()
    errors = []
    try:
        text = _get_ok(
            sess, f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout,
        ).text
        for line in text.splitlines():
            if "," in line:
                sub = line.split(",")[0].strip().lower()
                if sub.endswith(f".{domain}") or sub == domain:
                    subs.add(sub)
        # errors arrive as one line of text with status 200
        if not subs and text.strip() and "no dns a records" not in text.lower():
            errors.append(text.strip().splitlines()[0][:80])
    except Exception as exc:
        _dbg(f"hackertarget: {exc}")
        errors.append(_reason(exc))
    return _finish(emails, subs, errors)


def source_alienvault(domain: str, sess, timeout: int,
                      api_key: str = "") -> tuple:
    """AlienVault OTX passive DNS (requires a free API key)."""
    emails = set()
    subs   = set()
    errors = []
    sub_re = _subdomain_re(domain)
    page   = 1
    while page <= 5:
        try:
            data = _get_ok(
                sess,
                f"https://otx.alienvault.com/api/v1/indicators/domain/"
                f"{domain}/passive_dns?page={page}&limit=50",
                timeout, headers={"X-OTX-API-KEY": api_key},
            ).json()
            records = data.get("passive_dns") or []
            if not records:
                break
            for rec in records:
                hostname = rec.get("hostname") or ""
                subs.update(_extract_subdomains(hostname, domain, sub_re))
                emails.update(_extract_emails(hostname))
            if not data.get("has_next"):
                break
            page += 1
        except Exception as exc:
            _dbg(f"alienvault p{page}: {exc}")
            errors.append(_reason(exc))
            break
    return _finish(emails, subs, errors)


def source_certspotter(domain: str, sess, timeout: int) -> tuple:
    """Cert Spotter — Certificate Transparency, public API."""
    subs   = set()
    errors = []
    sub_re = _subdomain_re(domain)
    after  = ""
    try:
        for _ in range(5):              # 100 certificates a page
            page = _get_ok(
                sess, "https://api.certspotter.com/v1/issuances", timeout,
                params={"domain": domain, "include_subdomains": "true",
                        "expand": "dns_names", **({"after": after} if after else {})},
            ).json()
            for cert in page:
                subs.update(_extract_subdomains("\n".join(cert.get("dns_names") or []), domain, sub_re))
            if len(page) < 100:
                break
            after = str(page[-1]["id"])
    except Exception as exc:
        _dbg(f"certspotter: {exc}")
        errors.append(_reason(exc))
    return _finish(set(), subs, errors)


def source_rapiddns(domain: str, sess, timeout: int) -> tuple:
    """RapidDNS — subdomain search."""
    emails = set()
    subs   = set()
    errors = []
    sub_re = _subdomain_re(domain)
    try:
        r = _get_ok(
            sess, f"https://rapiddns.io/subdomain/{domain}?full=1&down=1", timeout,
        )
        soup = BeautifulSoup(r.text, "html.parser")
        for td in soup.find_all("td"):
            text = td.get_text(strip=True)
            subs.update(_extract_subdomains(text, domain, sub_re))
            emails.update(_extract_emails(text))
    except Exception as exc:
        _dbg(f"rapiddns: {exc}")
        errors.append(_reason(exc))
    return _finish(emails, subs, errors)


def source_webpage(domain: str, sess, timeout: int) -> tuple:
    """Homepage + robots.txt + sitemap HTML extraction."""
    emails  = set()
    subs    = set()
    errors  = []
    reached = False
    sub_re  = _subdomain_re(domain)

    def _collect(text):
        emails.update(_extract_emails(text))
        subs.update(_extract_subdomains(text, domain, sub_re))

    targets = [
        (f"https://{domain}/",            True),
        (f"https://{domain}/robots.txt",  False),
        (f"https://{domain}/sitemap.xml", False),
        (f"https://{domain}/.well-known/security.txt", False),
        (f"http://{domain}/",             True),
    ]

    seen = {url for url, _ in targets}
    for url, is_home in targets:
        try:
            final, text = _get_page(sess, url, timeout)
            reached = True
            _collect(text)
            if not is_home:
                continue
            # Crawl internal links one level deep, in page order
            links = []
            for tag in BeautifulSoup(text, "html.parser").find_all("a", href=True):
                try:
                    link = urljoin(final, tag["href"].strip()).split("#")[0]
                    host = urlparse(link).hostname or ""
                except ValueError:
                    continue
                if (link.startswith(("http://", "https://")) and link not in seen
                        and (host == domain or host.endswith(f".{domain}"))):
                    seen.add(link)
                    links.append(link)
            # pages that usually carry addresses come first
            links.sort(key=lambda u: not re.search(
                r"contact|kontakt|about|impressum|imprint|team|staff|people|press|legal|privacy|support", u.lower()))
            for link in links[:15]:
                try:
                    _collect(_get_page(sess, link, max(1, timeout // 2))[1])
                except Exception as exc:
                    _dbg(f"webpage {link}: {exc}")
        except Exception as exc:
            _dbg(f"webpage {url}: {exc}")
            errors.append(_reason(exc))

    return _finish(emails, subs, [] if reached else errors)


def _name_list(sess, url: str, domain: str, timeout: int) -> tuple:
    """Services that answer with a plain JSON list of host names."""
    errors, subs = [], set()
    try:
        names = _get_ok(sess, url, timeout).json()
        if not isinstance(names, list):
            raise ValueError("not a list")
        subs = _extract_subdomains("\n".join(str(n) for n in names), domain, _subdomain_re(domain))
    except Exception as exc:
        _dbg(f"{url}: {exc}")
        errors.append(_reason(exc))
    return _finish(set(), subs, errors)


def source_subdomaincenter(domain: str, sess, timeout: int) -> tuple:
    """subdomain.center — names seen by many crawlers."""
    return _name_list(sess, f"https://api.subdomain.center/?domain={domain}", domain, timeout)


def source_wayback(domain: str, sess, timeout: int) -> tuple:
    """Wayback Machine CDX API — hosts and emails in archived URLs."""
    emails = set()
    subs   = set()
    errors = []
    sub_re = _subdomain_re(domain)
    try:
        r = _get_ok(
            sess,
            f"http://web.archive.org/cdx/search/cdx"
            f"?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&limit=200",
            timeout,
        )
        for line in r.text.splitlines()[:200]:
            subs.update(_extract_subdomains(line, domain, sub_re))
            emails.update(_extract_emails(line))
    except Exception as exc:
        _dbg(f"wayback: {exc}")
        errors.append(_reason(exc))
    return _finish(emails, subs, errors)


def source_anubis(domain: str, sess, timeout: int) -> tuple:
    """AnubisDB — subdomains collected by the Anubis project."""
    return _name_list(sess, f"https://anubisdb.com/anubis/subdomains/{domain}", domain, timeout)


def source_securitytrails(domain: str, sess, timeout: int,
                           api_key: str = "") -> tuple:
    """SecurityTrails API (requires free API key)."""
    emails = set()
    subs   = set()
    errors = []
    try:
        if not api_key:
            raise SourceError("no API key")
        data = _get_ok(
            sess, f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
            timeout, headers={"APIKEY": api_key},
        ).json()
        for sub in data.get("subdomains") or []:
            subs.add(f"{sub}.{domain}".lower())
    except Exception as exc:
        _dbg(f"securitytrails: {exc}")
        errors.append(_reason(exc))
    return _finish(emails, subs, errors)


def source_urlscan(domain: str, sess, timeout: int) -> tuple:
    """urlscan.io — addresses in public website scans."""
    emails = set()
    subs   = set()
    errors = []
    sub_re = _subdomain_re(domain)
    try:
        found = _get_ok(sess, "https://urlscan.io/api/v1/search/", timeout,
                        params={"q": f"domain:{domain}", "size": 100}).json()
        for item in found.get("results") or []:
            for part in ("task", "page"):
                for key in ("url", "domain"):
                    text = str((item.get(part) or {}).get(key) or "")
                    subs.update(_extract_subdomains(text, domain, sub_re))
                    emails.update(_extract_emails(text))
    except Exception as exc:
        _dbg(f"urlscan: {exc}")
        errors.append(_reason(exc))
    return _finish(emails, subs, errors)


def source_dns_brute(domain: str, sess, timeout: int,
                     wordlist: list = None) -> tuple:
    """
    DNS brute-force subdomain enumeration.
    Requires dnspython (pip install dnspython).
    """
    if not HAVE_DNS:
        raise SourceError("dnspython is not installed")

    if wordlist is None:
        wordlist = _default_wordlist()

    def _lookup(fqdn):
        try:
            return {r.address for r in resolver.resolve(fqdn, "A")}
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return set()

    # A wildcard domain answers every name: learn that answer from names
    # nobody uses, and only keep hosts that answer something else.
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout  = min(3, timeout)
        resolver.lifetime = min(5, timeout)
        wildcard = set()
        for _ in range(3):
            wildcard |= _lookup(f"{secrets.token_hex(8)}.{domain}")
    except Exception as exc:
        _dbg(f"dns brute: {exc}")
        raise SourceError("DNS lookups failed")

    lock    = threading.Lock()
    found   = set()
    failed  = []
    stop_ev = threading.Event()

    def _check(sub):
        if stop_ev.is_set():
            return
        fqdn = f"{sub}.{domain}"
        try:
            ips = _lookup(fqdn)
        except Exception as exc:
            _dbg(f"dns brute {fqdn}: {exc}")
            with lock:
                failed.append(fqdn)
            return
        if ips - wildcard:
            with lock:
                found.add(fqdn)

    try:
        with ThreadPoolExecutor(max_workers=MAX_BRUTE_THREADS) as ex:
            futs = [ex.submit(_check, w) for w in wordlist]
            for f in as_completed(futs):
                f.result()
    except KeyboardInterrupt:
        stop_ev.set()

    errors = []
    if failed:
        errors.append(f"{len(failed)} of {len(wordlist)} DNS lookups failed")
    return _finish(set(), found, errors)


def load_wordlist(path: str) -> list:
    """Subdomain labels from a file; raises OSError / ValueError."""
    text  = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    words = [l.strip().strip(".").lower() for l in text.splitlines()
             if not l.startswith("#")]
    words = [w for w in dict.fromkeys(words)
             if re.fullmatch(r"[a-z0-9_\-]{1,63}(?:\.[a-z0-9_\-]{1,63})*", w)]
    if not words:
        raise ValueError(f"no usable words in {path}")
    return words


def _default_wordlist() -> list:
    """Built-in common subdomain wordlist."""
    common = [
        "www", "mail", "smtp", "pop", "imap", "mx", "ftp", "sftp",
        "ssh", "vpn", "remote", "api", "dev", "staging", "stage",
        "test", "beta", "alpha", "qa", "uat", "demo", "sandbox",
        "admin", "portal", "dashboard", "panel", "cp", "cpanel",
        "webmail", "owa", "exchange", "autodiscover", "outlook",
        "ns1", "ns2", "ns3", "ns4", "dns", "dns1", "dns2",
        "mx1", "mx2", "mx3", "relay", "email",
        "cdn", "static", "assets", "media", "img", "images",
        "files", "upload", "uploads", "download", "downloads",
        "s3", "storage", "blob", "cache", "proxy", "gateway",
        "app", "apps", "mobile", "m", "wap", "web", "web1", "web2",
        "shop", "store", "checkout", "cart", "payment", "pay",
        "blog", "news", "forum", "community", "support", "help",
        "docs", "wiki", "kb", "faq", "status", "monitor",
        "git", "gitlab", "github", "bitbucket", "svn", "repo",
        "ci", "cd", "jenkins", "build", "deploy", "prod",
        "db", "database", "mysql", "postgres", "redis", "mongo",
        "elastic", "kibana", "grafana", "prometheus", "influx",
        "auth", "sso", "login", "signup", "register", "account",
        "secure", "ssl", "tls", "ldap", "ad", "dc",
        "internal", "intranet", "corp", "office", "hr", "it",
        "cloud", "k8s", "kubernetes", "docker", "registry",
        "backup", "bak", "archive", "old", "legacy",
        "v1", "v2", "v3", "api-v1", "api-v2",
        "ws", "websocket", "socket", "stream", "live", "rtmp",
        "mail2", "smtp2", "bounce", "noreply", "no-reply",
        "alerts", "notification", "notify", "mailer",
        "search", "maps", "geo", "analytics", "track", "pixel",
        "link", "links", "url", "short",
        "crm", "erp", "jira", "confluence", "slack",
        "meet", "video", "zoom", "webinar",
        "vpn1", "vpn2", "ras", "rdp", "bastion",
        "firewall", "fw", "gw", "lb", "loadbalancer",
        "nagios", "zabbix", "splunk", "siem",
        "phpmyadmin", "pma", "adminer",
        "wp", "wordpress", "drupal", "joomla", "magento",
        "ecommerce", "marketplace",
    ]
    return common
