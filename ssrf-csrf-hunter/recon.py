"""URL harvesting + LIVE "spider this host" (Burp-style active crawl).

Two layers:
  * PASSIVE  — gau + waybackurls (historical URLs, may be stale)
  * ACTIVE   — katana (headless, follows links, JS crawl, crawls FORMS) +
               hakrawler/gospider, then we parse every crawled live page for
               <form> fields to synthesise LIVE parameterised URLs, and run
               arjun to brute-discover hidden params on param-less endpoints.
This surfaces LIVE parameters that never appear in archives — exactly what
Burp's "Spider this host" gave you.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from urllib.parse import urlencode, urljoin, urlparse

import httpx

try:
    from bs4 import BeautifulSoup
    HAVE_BS4 = True
except Exception:
    HAVE_BS4 = False


def _run(cmd, stdin=None, timeout=180):
    try:
        return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def _host(domain: str) -> str:
    return urlparse(domain).netloc or domain.replace("https://", "").replace("http://", "").strip("/")


# ── LIVE form -> parameterised URL extraction ────────────────────────────────
def _forms_to_urls(page_url: str, html: str) -> list[str]:
    """Turn every live <form> on a page into a testable parameterised URL."""
    if not HAVE_BS4:
        return []
    out = []
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return []
    for form in soup.find_all("form"):
        action = urljoin(page_url, form.get("action") or page_url)
        names = [i.get("name") for i in form.find_all(["input", "textarea", "select"]) if i.get("name")]
        if not names:
            continue
        q = urlencode({n: "test" for n in names})
        sep = "&" if "?" in action else "?"
        out.append(f"{action}{sep}{q}")           # GET-style probe URL
    return out


def _extract_live_params(pages: list[str], host: str, client: httpx.Client, log, cap=60) -> list[str]:
    found = []
    for url in pages[:cap]:
        if host not in urlparse(url).netloc:
            continue
        try:
            r = client.get(url, timeout=10, follow_redirects=True)
        except Exception:
            continue
        found += _forms_to_urls(str(r.url), r.text)
    return found


# ── main ─────────────────────────────────────────────────────────────────────
def harvest(domain: str, depth: int = 3, active: bool = True, log=print,
            verify_tls: bool = True) -> list[str]:
    host = _host(domain)
    base = f"https://{host}"
    all_urls: set[str] = set()
    crawled_pages: set[str] = set()

    # PASSIVE (historical)
    if shutil.which("gau"):
        log("[spider] gau (historical)"); all_urls.update(_run(["gau", "--threads", "5", host]).splitlines())
    if shutil.which("waybackurls"):
        log("[spider] waybackurls (historical)"); all_urls.update(_run(["waybackurls"], stdin=host).splitlines())

    # ACTIVE — the real "spider this host": live crawl + forms + JS
    if active and shutil.which("katana"):
        log("[spider] katana LIVE crawl (headless, forms, JS)")
        out = _run(["katana", "-u", base, "-d", str(depth), "-jc", "-kf", "all",
                    "-fx", "-aff", "-headless", "-no-sandbox", "-silent", "-c", "15"], timeout=240)
        for u in out.splitlines():
            all_urls.add(u.strip()); crawled_pages.add(u.strip())
    if active and shutil.which("hakrawler"):
        log("[spider] hakrawler LIVE crawl")
        out = _run(["hakrawler", "-d", str(depth), "-subs"], stdin=base, timeout=180)
        for u in out.splitlines():
            all_urls.add(u.strip()); crawled_pages.add(u.strip())
    if active and shutil.which("gospider"):
        log("[spider] gospider LIVE crawl")
        out = _run(["gospider", "-s", base, "-d", str(depth), "-c", "10", "--js", "-q"], timeout=180)
        for line in out.splitlines():
            for tok in line.split():
                if tok.startswith("http"):
                    all_urls.add(tok); crawled_pages.add(tok)

    # keep in-scope
    inscope = {u.strip() for u in all_urls if u.strip().startswith("http") and host in urlparse(u).netloc}

    # LIVE form params (parse crawled pages for <form> fields -> param URLs)
    param_urls = {u for u in inscope if "=" in urlparse(u).query}
    if active:
        client = httpx.Client(verify=verify_tls, headers={"User-Agent": "Mozilla/5.0 spider"})
        pages = [u for u in inscope if "=" not in urlparse(u).query] or [base]
        live = _extract_live_params(list(crawled_pages | set(pages)), host, client, log)
        if live:
            log(f"[spider] +{len(live)} LIVE form-derived param URLs")
            param_urls.update(live)
        client.close()

    param_urls = sorted(param_urls)

    # ARJUN active param discovery on param-less live endpoints (Burp-like brute)
    if active and shutil.which("arjun"):
        endpoints = sorted({f"{urlparse(u).scheme}://{urlparse(u).netloc}{urlparse(u).path}"
                            for u in inscope if "=" not in urlparse(u).query})[:15]
        if endpoints:
            log(f"[spider] arjun param discovery on {len(endpoints)} endpoints")
            tmp = "arjun_targets.txt"
            open(tmp, "w").write("\n".join(endpoints))
            out = _run(["arjun", "-i", tmp, "-oT", "arjun_found.txt", "-q"], timeout=240)
            if os.path.exists("arjun_found.txt"):
                param_urls += [l.strip() for l in open("arjun_found.txt") if l.strip().startswith("http")]

    # dedup by param skeleton
    param_urls = sorted(set(param_urls))
    if shutil.which("uro") and param_urls:
        param_urls = [d.strip() for d in _run(["uro"], stdin="\n".join(param_urls)).splitlines() if d.strip()]
    log(f"[spider] TOTAL {len(param_urls)} parameterised URLs (live + historical + brute)")
    return param_urls
