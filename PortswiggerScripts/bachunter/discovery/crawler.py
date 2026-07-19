"""
Crawler — best-effort endpoint discovery for access-control testing.

Walks the target as the lowest *authenticated* identity we have (a real USER
session sees more of the app than anon does), harvesting:

  - <a href> links            -> source="crawl"
  - <form> targets            -> source="form"  (method + input names captured)
  - JS endpoint string literals -> source="js"  (fetch('...'), url:'...', "/api/...")

plus a handful of seeded "obvious" endpoints every app tends to expose.

We stay strictly same-origin, honour `max_endpoints`/`depth`, and dedupe by
`Endpoint.key()` so the engine gets a clean, bounded worklist. Nothing here
raises on a bad request — discovery is best-effort by design.
"""
from __future__ import annotations

import re
from collections import deque
from typing import Optional
from urllib.parse import urljoin, urlsplit, parse_qsl

from bs4 import BeautifulSoup

from ..core.http import HttpClient
from ..core.models import Endpoint, Role
from ..core.session import SessionManager


# Param names worth flagging — these are the levers IDOR/priv-esc rides on.
_INTERESTING_PARAM_HINTS = (
    "id", "user", "userid", "user_id", "uid", "account", "acct", "role",
    "admin", "owner", "customer", "order", "invoice", "doc", "file",
    "key", "token", "email", "ref", "object", "number", "no",
)

# Obvious endpoints worth seeding even if nothing links to them.
_SEED_PATHS = (
    "/", "/admin", "/administrator", "/account", "/profile", "/me",
    "/settings", "/dashboard", "/users", "/user", "/api", "/api/users",
    "/api/user", "/api/admin", "/orders", "/cart", "/login", "/logout",
    "/my-account", "/admin/users", "/admin/delete", "/portal",
)

# Regexes for prying endpoint-looking strings out of JavaScript / inline JS.
_JS_PATTERNS = (
    re.compile(r"""\bfetch\(\s*['"]([^'"]+)['"]""", re.I),
    re.compile(r"""\b(?:axios|ajax)(?:\.\w+)?\(\s*['"]([^'"]+)['"]""", re.I),
    re.compile(r"""\.open\(\s*['"][A-Z]+['"]\s*,\s*['"]([^'"]+)['"]""", re.I),
    re.compile(r"""\burl\s*:\s*['"]([^'"]+)['"]""", re.I),
    re.compile(r"""\b(?:href|action|endpoint|path|src)\s*[:=]\s*['"](/[^'"]+)['"]""", re.I),
    re.compile(r"""['"](/(?:api|rest|graphql|admin|v\d)/[^'"\s?#]+)['"]"""),
)

# Broader API-path miner for fetched JS bundles: catch versioned / nested API
# routes and absolute same-origin API URLs that SPAs embed in their bundles.
_JS_APIPATH_RE = re.compile(
    r"""['"]((?:https?:)?/(?:[A-Za-z0-9_\-]+/)*"""
    r"""(?:api|rest|graphql|v\d+|users?|accounts?|orders?|appointments?|"""
    r"""profile|admin|internal)(?:/[A-Za-z0-9_\-{}:./]*)?)['"]""",
    re.I,
)

# Things that look like links but aren't fetchable HTTP endpoints.
_SKIP_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "blob:", "#")
# Static asset extensions we don't bother queuing as crawl targets.
_ASSET_EXT = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".pdf", ".zip", ".mp4",
    ".webp", ".webm", ".mp3",
)


class Crawler:
    """Same-origin link/form/JS crawler that emits :class:`Endpoint` targets."""

    def __init__(self, verbose: bool = False) -> None:
        self.verbose = verbose

    # ------------------------------------------------------------------ #
    def crawl(
        self,
        base_url: str,
        sessions: SessionManager,
        max_endpoints: int = 200,
        depth: int = 2,
        max_js_files: int = 25,
    ) -> list[Endpoint]:
        """Discover up to `max_endpoints` endpoints within `depth` hops.

        Crawls using the authenticated USER client when available, otherwise
        falls back to the anonymous client. Returns a deduped list of
        Endpoints (keyed by :meth:`Endpoint.key`). All requests are GETs, so
        discovery is non-destructive and safe on production targets.
        """
        client = self._pick_client(sessions)
        base_url = base_url.rstrip("/") or base_url
        origin = self._origin(base_url)

        endpoints: dict[str, Endpoint] = {}
        js_srcs: dict[str, None] = {}   # external <script src> seen (ordered set)

        # 1) Seed obvious endpoints so coverage doesn't depend on crawling luck.
        for path in _SEED_PATHS:
            self._add(endpoints, Endpoint(
                method="GET", url=urljoin(base_url + "/", path.lstrip("/")),
                source="seed",
            ), max_endpoints)

        if client is None:
            return list(endpoints.values())

        # 1b) robots.txt + sitemap.xml are cheap, high-signal URL sources.
        for url in self._discover_from_sitemaps(client, base_url, origin):
            self._add(endpoints, self._endpoint_from_url("GET", url, "sitemap"),
                      max_endpoints)

        # 2) BFS the link graph, same-origin only, bounded by depth + budget.
        start = base_url if urlsplit(base_url).path else base_url + "/"
        seen_pages: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(start, 0)])

        while queue and len(endpoints) < max_endpoints:
            page_url, d = queue.popleft()
            norm = self._norm_page(page_url)
            if norm in seen_pages:
                continue
            seen_pages.add(norm)

            ex = self._safe_get(client, page_url)
            if ex is None or ex.error or not ex.body:
                continue

            # The page itself is a reachable GET endpoint.
            self._add(endpoints, self._endpoint_from_url("GET", page_url, "crawl"),
                      max_endpoints)

            ctype = (ex.response_headers.get("Content-Type")
                     or ex.response_headers.get("content-type") or "").lower()
            if "html" not in ctype and not _looks_html(ex.body):
                continue

            try:
                soup = BeautifulSoup(ex.body, "html.parser")
            except Exception:
                continue

            # --- forms ---------------------------------------------------
            for form in soup.find_all("form"):
                ep = self._endpoint_from_form(form, ex.url, origin)
                if ep is not None:
                    self._add(endpoints, ep, max_endpoints)

            # --- anchors -------------------------------------------------
            child_links: list[str] = []
            for a in soup.find_all("a", href=True):
                target = self._resolve(a["href"], ex.url, origin)
                if target is None:
                    continue
                self._add(endpoints, self._endpoint_from_url("GET", target, "crawl"),
                          max_endpoints)
                if not _is_asset(target):
                    child_links.append(target)

            # --- JS endpoint strings (inline) ---------------------------
            for js_url in self._extract_js(soup, ex.body, ex.url, origin):
                self._add(endpoints, self._endpoint_from_url("GET", js_url, "js"),
                          max_endpoints)

            # --- remember external <script src> to mine after the BFS ----
            for s in soup.find_all("script", src=True):
                src = self._resolve(s["src"], ex.url, origin)
                if src and src not in js_srcs:
                    js_srcs[src] = None

            # Enqueue children for the next depth level.
            if d < depth:
                for link in child_links:
                    if len(endpoints) >= max_endpoints:
                        break
                    if self._norm_page(link) not in seen_pages:
                        queue.append((link, d + 1))

        # 3) Fetch a bounded set of external JS bundles and mine them for API
        #    endpoints — this is where SPAs (React/Angular/Vue) hide their real
        #    routes, so it dramatically improves coverage on modern apps.
        for src in list(js_srcs)[:max_js_files]:
            if len(endpoints) >= max_endpoints:
                break
            js_ex = self._safe_get(client, src)
            if js_ex is None or js_ex.error or not js_ex.body:
                continue
            for js_url in self._mine_js_text(js_ex.body, src, origin):
                self._add(endpoints, self._endpoint_from_url("GET", js_url, "js-bundle"),
                          max_endpoints)

        return list(endpoints.values())

    # ----- identity selection ----------------------------------------- #
    @staticmethod
    def _pick_client(sessions: SessionManager) -> Optional[HttpClient]:
        """Prefer the authenticated USER session; fall back to anon."""
        if sessions.is_authenticated(Role.USER):
            client = sessions.client_for(Role.USER)
            if client is not None:
                return client
        return sessions.client_for(Role.ANON)

    # ----- request helper --------------------------------------------- #
    def _safe_get(self, client: HttpClient, url: str):
        """GET that never raises — returns None on hard failure."""
        try:
            return client.get(url, allow_redirects=True)
        except Exception as exc:  # pragma: no cover - defensive only
            if self.verbose:
                print(f"[crawler] GET failed {url}: {exc}")
            return None

    # ----- endpoint construction -------------------------------------- #
    def _endpoint_from_url(self, method: str, url: str, source: str) -> Endpoint:
        sp = urlsplit(url)
        params = dict(parse_qsl(sp.query, keep_blank_values=True))
        # Drop the query for a canonical URL; params travel separately.
        clean = sp._replace(query="", fragment="").geturl()
        return Endpoint(
            method=method.upper(),
            url=clean,
            params=params,
            source=source,
            interesting_params=self._flag_params(params.keys()),
        )

    def _endpoint_from_form(self, form, page_url: str, origin: str) -> Optional[Endpoint]:
        action = form.get("action")
        target = self._resolve(action if action is not None else page_url,
                               page_url, origin)
        if target is None:
            return None
        method = (form.get("method") or "GET").upper()
        params: dict[str, str] = {}
        for tag in form.find_all(("input", "textarea", "select")):
            name = tag.get("name")
            if not name:
                continue
            params[name] = tag.get("value", "") or ""
        sp = urlsplit(target)
        params.update(parse_qsl(sp.query, keep_blank_values=True))
        clean = sp._replace(query="", fragment="").geturl()
        return Endpoint(
            method=method,
            url=clean,
            params=params,
            content_type=("application/x-www-form-urlencoded"
                          if method == "POST" else None),
            source="form",
            interesting_params=self._flag_params(params.keys()),
        )

    # ----- JS extraction ---------------------------------------------- #
    def _extract_js(self, soup, body: str, page_url: str, origin: str) -> list[str]:
        """Mine endpoint-looking string literals from inline + linked JS."""
        out: list[str] = []
        seen: set[str] = set()
        blobs = [s.string or s.get_text() or "" for s in soup.find_all("script")]
        blobs.append(body)  # catch JS the parser may have skipped
        for blob in blobs:
            if not blob:
                continue
            for pat in _JS_PATTERNS:
                for m in pat.findall(blob):
                    cand = m if isinstance(m, str) else (m[0] if m else "")
                    cand = cand.strip()
                    if not cand or cand in seen:
                        continue
                    seen.add(cand)
                    resolved = self._resolve(cand, page_url, origin)
                    if resolved is not None:
                        out.append(resolved)
        return out

    def _mine_js_text(self, text: str, page_url: str, origin: str) -> list[str]:
        """Mine endpoint-looking strings from a fetched JS bundle (text only)."""
        out: list[str] = []
        seen: set[str] = set()
        for pat in (*_JS_PATTERNS, _JS_APIPATH_RE):
            for m in pat.findall(text or ""):
                cand = (m if isinstance(m, str) else (m[0] if m else "")).strip()
                if not cand or cand in seen:
                    continue
                seen.add(cand)
                resolved = self._resolve(cand, page_url, origin)
                if resolved is not None and not _is_asset(resolved):
                    out.append(resolved)
        return out

    # ----- robots.txt / sitemap.xml ----------------------------------- #
    def _discover_from_sitemaps(self, client, base_url: str, origin: str) -> list[str]:
        """Pull URLs from robots.txt (Sitemap: / Disallow:) and sitemap.xml.
        Bounded and best-effort; every request is a GET."""
        urls: list[str] = []
        seen: set[str] = set()
        sitemaps: list[str] = [urljoin(base_url + "/", "sitemap.xml")]

        robots = self._safe_get(client, urljoin(base_url + "/", "robots.txt"))
        if robots is not None and robots.body and not robots.error:
            for sm in re.findall(r"(?i)Sitemap:\s*(\S+)", robots.body):
                if sm not in sitemaps:
                    sitemaps.append(sm.strip())
            for dis in re.findall(r"(?i)Disallow:\s*(\S+)", robots.body):
                r = self._resolve(dis, base_url + "/", origin)
                if r and r not in seen:
                    seen.add(r); urls.append(r)

        for sm in sitemaps[:5]:                     # cap: don't chase sitemap trees
            ex = self._safe_get(client, sm)
            if ex is None or ex.error or not ex.body:
                continue
            for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", ex.body, re.I):
                r = self._resolve(loc, base_url + "/", origin)
                if r and r not in seen and not _is_asset(r):
                    seen.add(r); urls.append(r)
                if len(urls) >= 200:                # sane bound
                    return urls
        return urls

    # ----- URL plumbing ----------------------------------------------- #
    def _resolve(self, raw: str, page_url: str, origin: str) -> Optional[str]:
        """Resolve a raw href/string to a same-origin absolute URL or None."""
        if raw is None:
            return None
        raw = raw.strip()
        if not raw:
            return None
        low = raw.lower()
        if low.startswith(_SKIP_SCHEMES):
            return None
        try:
            absolute = urljoin(page_url, raw)
        except Exception:
            return None
        sp = urlsplit(absolute)
        if sp.scheme not in ("http", "https"):
            return None
        if self._origin(absolute) != origin:
            return None
        return sp._replace(fragment="").geturl()

    @staticmethod
    def _origin(url: str) -> str:
        sp = urlsplit(url)
        return f"{sp.scheme}://{sp.netloc}".lower()

    @staticmethod
    def _norm_page(url: str) -> str:
        """Identity for the *page* BFS (path + sorted query)."""
        sp = urlsplit(url)
        q = "&".join(sorted(p for p, _ in parse_qsl(sp.query)))
        return f"{sp.path.rstrip('/') or '/'}?{q}"

    @staticmethod
    def _flag_params(names) -> list[str]:
        flagged = []
        for n in names:
            ln = n.lower()
            if any(h == ln or h in ln for h in _INTERESTING_PARAM_HINTS):
                flagged.append(n)
        return flagged

    @staticmethod
    def _add(store: dict[str, Endpoint], ep: Endpoint, max_endpoints: int) -> None:
        if len(store) >= max_endpoints:
            return
        k = ep.key()
        if k not in store:
            store[k] = ep


# --------------------------------------------------------------------- #
def _is_asset(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return path.endswith(_ASSET_EXT)


def _looks_html(body: str) -> bool:
    head = body[:512].lower()
    return "<html" in head or "<!doctype html" in head or "<body" in head
