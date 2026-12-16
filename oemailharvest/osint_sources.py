from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
import threading
import time

from .colour_design_system import _dbg
from .deps import BeautifulSoup, HAVE_DNS, dns
from .domain_helpers import _extract_emails, _extract_subdomains, _subdomain_re
from .identity_constants import MAX_BRUTE_THREADS, UA

# ═══════════════════════════════════════════════════════════════
# OSINT SOURCE FUNCTIONS
# ═══════════════════════════════════════════════════════════════


# Each source returns (emails: set, subdomains: set)

def source_crtsh(domain: str, sess, timeout: int) -> tuple:
    """crt.sh — Certificate Transparency logs (JSON API)."""
    emails = set()
    subs   = set()
    sub_re = _subdomain_re(domain)
    urls   = [
        f"https://crt.sh/?q=%.{domain}&output=json",
        f"https://crt.sh/?q={domain}&output=json",
    ]
    for url in urls:
        try:
            r = sess.get(url, timeout=timeout)
            if r.status_code != 200:
                continue
            for entry in r.json():
                for field in ("name_value", "common_name"):
                    val = entry.get(field, "")
                    for part in val.splitlines():
                        part = part.strip().lstrip("*.")
                        subs.update(_extract_subdomains(part, domain, sub_re))
                        emails.update(_extract_emails(part))
        except Exception as exc:
            _dbg(f"crtsh: {exc}")
    return emails, subs


def source_hackertarget(domain: str, sess, timeout: int) -> tuple:
    """HackerTarget free hostsearch API."""
    emails = set()
    subs   = set()
    try:
        r = sess.get(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            timeout=timeout,
        )
        if r.status_code == 200 and "error" not in r.text.lower()[:40]:
            for line in r.text.splitlines():
                if "," in line:
                    sub = line.split(",")[0].strip().lower()
                    if sub.endswith(f".{domain}") or sub == domain:
                        subs.add(sub)
    except Exception as exc:
        _dbg(f"hackertarget: {exc}")
    return emails, subs


def source_alienvault(domain: str, sess, timeout: int) -> tuple:
    """AlienVault OTX passive DNS."""
    emails = set()
    subs   = set()
    sub_re = _subdomain_re(domain)
    page   = 1
    while page <= 5:
        try:
            r = sess.get(
                f"https://otx.alienvault.com/api/v1/indicators/domain/"
                f"{domain}/passive_dns?page={page}&limit=50",
                timeout=timeout,
            )
            if r.status_code != 200:
                break
            data    = r.json()
            records = data.get("passive_dns", [])
            if not records:
                break
            for rec in records:
                hostname = rec.get("hostname", "")
                subs.update(_extract_subdomains(hostname, domain, sub_re))
                emails.update(_extract_emails(hostname))
            if not data.get("has_next"):
                break
            page += 1
        except Exception as exc:
            _dbg(f"alienvault p{page}: {exc}")
            break
    return emails, subs


def source_bufferover(domain: str, sess, timeout: int) -> tuple:
    """BufferOver.run — passive DNS."""
    emails = set()
    subs   = set()
    sub_re = _subdomain_re(domain)
    try:
        r = sess.get(
            f"https://dns.bufferover.run/dns?q=.{domain}",
            timeout=timeout,
        )
        if r.status_code == 200:
            data = r.json()
            for key in ("FDNS_A", "RDNS"):
                for entry in data.get(key) or []:
                    parts = entry.split(",")
                    for p in parts:
                        p = p.strip()
                        subs.update(_extract_subdomains(p, domain, sub_re))
                        emails.update(_extract_emails(p))
    except Exception as exc:
        _dbg(f"bufferover: {exc}")
    return emails, subs


def source_rapiddns(domain: str, sess, timeout: int) -> tuple:
    """RapidDNS — subdomain search."""
    emails = set()
    subs   = set()
    sub_re = _subdomain_re(domain)
    try:
        r = sess.get(
            f"https://rapiddns.io/subdomain/{domain}?full=1&down=1",
            timeout=timeout,
        )
        if r.status_code == 200:
            soup = BeautifulSoup(r.text, "html.parser")
            for td in soup.find_all("td"):
                text = td.get_text(strip=True)
                subs.update(_extract_subdomains(text, domain, sub_re))
                emails.update(_extract_emails(text))
    except Exception as exc:
        _dbg(f"rapiddns: {exc}")
    return emails, subs


def source_webpage(domain: str, sess, timeout: int) -> tuple:
    """Homepage + robots.txt + sitemap HTML extraction."""
    emails = set()
    subs   = set()
    sub_re = _subdomain_re(domain)

    targets = [
        f"https://{domain}",
        f"https://{domain}/robots.txt",
        f"https://{domain}/sitemap.xml",
        f"http://{domain}",
    ]

    seen = set()
    for url in targets:
        try:
            r = sess.get(url, timeout=timeout, allow_redirects=True)
            text = r.text
            emails.update(_extract_emails(text))
            subs.update(_extract_subdomains(text, domain, sub_re))

            # Crawl internal links one level deep
            if url.endswith(domain) or url.endswith(domain + "/"):
                soup  = BeautifulSoup(text, "html.parser")
                links = set()
                for tag in soup.find_all("a", href=True):
                    href = tag["href"]
                    if href.startswith("/") and href not in seen:
                        links.add(f"https://{domain}{href}")
                        seen.add(href)
                for link in list(links)[:15]:
                    try:
                        lr = sess.get(link, timeout=timeout // 2,
                                      allow_redirects=True)
                        emails.update(_extract_emails(lr.text))
                        subs.update(_extract_subdomains(lr.text, domain, sub_re))
                    except Exception:
                        pass
        except Exception as exc:
            _dbg(f"webpage {url}: {exc}")

    return emails, subs


def source_dnsdumpster(domain: str, sess, timeout: int) -> tuple:
    """DNSDumpster — passive DNS (HTML scrape)."""
    emails = set()
    subs   = set()
    sub_re = _subdomain_re(domain)
    try:
        r0 = sess.get("https://dnsdumpster.com/", timeout=timeout)
        m  = re.search(
            r'csrfmiddlewaretoken[^>]*value=["\']([^"\']+)["\']', r0.text
        )
        if not m:
            return emails, subs
        csrf = m.group(1)
        r = sess.post(
            "https://dnsdumpster.com/",
            data    = {"csrfmiddlewaretoken": csrf,
                       "targetip": domain, "user": "free"},
            headers = {"Referer": "https://dnsdumpster.com/"},
            timeout = timeout,
        )
        soup = BeautifulSoup(r.text, "html.parser")
        for td in soup.find_all("td"):
            text = td.get_text(" ", strip=True)
            subs.update(_extract_subdomains(text, domain, sub_re))
            emails.update(_extract_emails(text))
    except Exception as exc:
        _dbg(f"dnsdumpster: {exc}")
    return emails, subs


def source_wayback(domain: str, sess, timeout: int) -> tuple:
    """Wayback Machine CDX API — extract emails from archived pages."""
    emails = set()
    subs   = set()
    sub_re = _subdomain_re(domain)
    try:
        r = sess.get(
            f"http://web.archive.org/cdx/search/cdx"
            f"?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&limit=200",
            timeout=timeout,
        )
        if r.status_code == 200:
            for line in r.text.splitlines()[:200]:
                line = line.strip()
                subs.update(_extract_subdomains(line, domain, sub_re))
                emails.update(_extract_emails(line))
    except Exception as exc:
        _dbg(f"wayback: {exc}")
    return emails, subs


def source_threatcrowd(domain: str, sess, timeout: int) -> tuple:
    """ThreatCrowd / ThreatMiner passive DNS."""
    emails = set()
    subs   = set()
    sub_re = _subdomain_re(domain)
    # ThreatMiner (ThreatCrowd successor)
    try:
        r = sess.get(
            f"https://api.threatminer.org/v2/domain.php"
            f"?q={domain}&rt=5",
            timeout=timeout,
        )
        if r.status_code == 200:
            data = r.json()
            for s in data.get("results", []):
                subs.update(_extract_subdomains(s, domain, sub_re))
                emails.update(_extract_emails(s))
    except Exception as exc:
        _dbg(f"threatminer: {exc}")
    return emails, subs


def source_securitytrails(domain: str, sess, timeout: int,
                           api_key: str = "") -> tuple:
    """SecurityTrails API (requires free API key)."""
    emails = set()
    subs   = set()
    if not api_key:
        return emails, subs
    sub_re = _subdomain_re(domain)
    try:
        r = sess.get(
            f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
            headers = {"APIKEY": api_key},
            timeout = timeout,
        )
        if r.status_code == 200:
            data = r.json()
            for sub in data.get("subdomains", []):
                full = f"{sub}.{domain}"
                subs.add(full)
    except Exception as exc:
        _dbg(f"securitytrails: {exc}")
    return emails, subs


def source_google_dork(domain: str, sess, timeout: int) -> tuple:
    """
    Simulated Google dork scrape via Google's public search.
    Rate-limited; may get blocked — used as best-effort.
    Dorks: site:domain email, @domain filetype:txt, etc.
    """
    emails = set()
    subs   = set()
    sub_re = _subdomain_re(domain)
    dorks  = [
        f"site:{domain} email",
        f'"@{domain}" -site:{domain}',
    ]
    for dork in dorks:
        try:
            r = sess.get(
                "https://www.google.com/search",
                params  = {"q": dork, "num": 20},
                headers = {"User-Agent": UA},
                timeout = timeout,
            )
            if r.status_code == 200:
                text = r.text
                emails.update(_extract_emails(text))
                subs.update(_extract_subdomains(text, domain, sub_re))
            time.sleep(1.5)  # polite delay
        except Exception as exc:
            _dbg(f"google_dork '{dork}': {exc}")
    return emails, subs


def source_dns_brute(domain: str, sess, timeout: int,
                     wordlist: list = None) -> tuple:
    """
    DNS brute-force subdomain enumeration.
    Requires dnspython (pip install dnspython).
    """
    emails = set()
    subs   = set()

    if not HAVE_DNS:
        return emails, subs

    if wordlist is None:
        wordlist = _default_wordlist()

    resolver = dns.resolver.Resolver()
    resolver.timeout  = min(3, timeout)
    resolver.lifetime = min(5, timeout)

    lock    = threading.Lock()
    found   = set()
    stop_ev = threading.Event()

    def _check(sub):
        if stop_ev.is_set():
            return
        fqdn = f"{sub}.{domain}"
        try:
            resolver.resolve(fqdn, "A")
            with lock:
                found.add(fqdn)
        except (dns.exception.DNSException, Exception):
            pass

    try:
        with ThreadPoolExecutor(max_workers=MAX_BRUTE_THREADS) as ex:
            futs = [ex.submit(_check, w) for w in wordlist]
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception:
                    pass
    except KeyboardInterrupt:
        stop_ev.set()

    subs.update(found)
    return emails, subs


def _default_wordlist() -> list:
    """Built-in common subdomain wordlist (~350 entries)."""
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
