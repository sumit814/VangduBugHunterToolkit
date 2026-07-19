"""
Forced-browsing discovery — find admin/sensitive paths the crawler will never
reach because nothing links to them.

Two sources feed the endpoint list:
  * ``/robots.txt`` Disallow rules and ``/sitemap.xml`` <loc> entries (the app
    itself telling us where the interesting stuff lives), and
  * a small built-in wordlist of classic admin / management / leak paths.

Everything is probed with the ANON client. We don't decide access control here
(that's the differential engine's job) — we just surface candidate Endpoints and
flag the ones that answered with something other than a flat 404/403, so the
techniques downstream know where to point the differential.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from ..core.models import Endpoint, Role
from ..core.session import SessionManager

# Classic admin / management / leak paths. Kept deliberately short (~40) so the
# robots/sitemap finds can be appended without blowing past ~60 probes total.
_WORDLIST: tuple[str, ...] = (
    "/admin", "/administrator", "/admin/", "/admin-panel", "/management",
    "/manager", "/console", "/dashboard", "/admin/delete", "/admin/users",
    "/user/admin", "/api/admin", "/admin.php", "/wp-admin", "/.git/config",
    "/backup", "/config", "/server-status", "/admin/config", "/admin/login",
    "/adminpanel", "/cpanel", "/phpmyadmin", "/.env", "/api/v1/admin",
    "/internal", "/private", "/staff", "/superuser", "/control",
)

# Hard cap so a noisy robots.txt can't turn discovery into a scan.
_MAX_PATHS = 60


class ForcedBrowse:
    """Discovers hidden admin/sensitive endpoints by probing a wordlist plus
    any paths leaked via robots.txt / sitemap.xml.

    Stateless across targets — pass a fresh ``base_url`` each call.
    """

    name = "forced-browse"
    description = "Probe a wordlist + robots/sitemap paths for admin surfaces."

    def discover(self, base_url: str, sessions: SessionManager) -> list[Endpoint]:
        """Probe candidate paths as ANON and return them as Endpoints.

        Every probed path is returned (so callers see the full attempted
        surface); paths that answered 200/302 are tagged ``"reachable"`` in
        ``interesting_params`` and the observed status is stashed there too.
        Never raises — a dead host yields an empty list.
        """
        base = base_url.rstrip("/")
        client = sessions.client_for(Role.ANON)
        if client is None:
            return []

        # path -> source ("wordlist" | "robots"). dict keeps first-seen source
        # and dedupes naturally; wordlist seeds first so it wins ties.
        candidates: dict[str, str] = {p: "wordlist" for p in _WORDLIST}
        for path in self._read_robots_and_sitemap(base, client):
            candidates.setdefault(path, "robots")
            if len(candidates) >= _MAX_PATHS:
                break

        endpoints: list[Endpoint] = []
        for path, source in list(candidates.items())[:_MAX_PATHS]:
            url = urljoin(base + "/", path.lstrip("/"))
            ep = Endpoint(method="GET", url=url, source=source)
            try:
                ex = client.get(url, allow_redirects=False)
            except Exception:  # best-effort: a single dead probe must not abort
                endpoints.append(ep)
                continue
            if ex.error or ex.status == 0:
                endpoints.append(ep)
                continue
            # 404 = absent, 403 = present-but-forbidden-to-anon. Everything else
            # (200/301/302/401/5xx...) is worth a closer differential look.
            ep.interesting_params.append(f"status={ex.status}")
            if ex.status not in (404, 403):
                ep.interesting_params.append("reachable")
            endpoints.append(ep)
        return endpoints

    # ----- source parsing -------------------------------------------------
    def _read_robots_and_sitemap(self, base: str, client) -> list[str]:
        """Pull Disallow paths from robots.txt and <loc> paths from sitemap.xml.

        Returns site-relative paths (leading slash). Off-host loc entries are
        dropped so we only forced-browse the in-scope origin.
        """
        host = urlsplit(base).netloc.lower()
        paths: list[str] = []
        seen: set[str] = set()

        def _add(raw: str) -> None:
            if not raw:
                return
            sp = urlsplit(raw)
            if sp.netloc and sp.netloc.lower() != host:
                return  # different origin — out of scope for forced browse
            path = sp.path or "/"
            if path and path not in seen:
                seen.add(path)
                paths.append(path)

        # robots.txt -> Disallow / Allow lines.
        try:
            ex = client.get(base + "/robots.txt", allow_redirects=False)
            if not ex.error and ex.status == 200:
                for line in (ex.body or "").splitlines():
                    m = re.match(r"\s*(?:dis)?allow\s*:\s*(\S+)", line, re.I)
                    if m and m.group(1) != "*":
                        _add(m.group(1))
        except Exception:
            pass

        # sitemap.xml -> <loc> entries.
        try:
            ex = client.get(base + "/sitemap.xml", allow_redirects=False)
            if not ex.error and ex.status == 200:
                soup = BeautifulSoup(ex.body or "", "html.parser")
                for loc in soup.find_all("loc"):
                    _add(loc.get_text(strip=True))
        except Exception:
            pass

        return paths
