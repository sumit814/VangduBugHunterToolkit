"""Autonomous acquisition — turn a bare URL into an attackable request.

Given only a base URL (and optionally credentials), this:
  1. loads the app, keeping a cookie jar, and grabs any JWT set as a cookie;
  2. reads the app's HTML + JS bundles to discover API endpoints;
  3. probes common token/session endpoints for an anonymous/guest JWT;
  4. optionally auto-logs-in (discovers the login form or uses a supplied spec)
     to obtain an authenticated JWT;
  5. auto-selects a protected endpoint (one that behaves differently with vs
     without the token) to use as the differential oracle.

Returns a ready-to-scan TargetRequest, so the operator does no manual capture.

Boundary (stated, not hidden): a token kept only in browser localStorage of a
pure SPA cannot be read over plain HTTP — that needs the optional headless
browser. Cookie-JWTs, token-returning APIs and login flows are all covered here.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from .differential import Sample
from .http_target import JWT_RE, TargetRequest

_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) jwt-forge"

# endpoints that commonly hand out a token without auth
_TOKEN_ENDPOINTS = [
    "/login", "/api/login", "/api/auth/login", "/auth/login", "/signin",
    "/api/session", "/api/auth/session", "/session", "/api/token", "/oauth/token",
    "/api/v1/auth", "/api/anonymous", "/api/guest", "/guest", "/api/register",
    "/graphql", "/api/me", "/me",
]
# endpoints that are commonly auth-gated (good differential oracles)
_PROTECTED_ENDPOINTS = [
    "/me", "/api/me", "/account", "/api/account", "/profile", "/api/profile",
    "/dashboard", "/settings", "/api/user", "/user", "/api/v1/me", "/home",
    "/admin", "/app", "/api/users/me",
]
_COOKIE_NAME_HINTS = ("session", "jwt", "token", "auth", "access", "id_token")


@dataclass
class Acquired:
    target: TargetRequest | None = None
    token: str | None = None
    cookie_name: str | None = None
    how: str = ""
    notes: list[str] = field(default_factory=list)


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _jwts_in_setcookie(resp: httpx.Response) -> list[tuple[str, str]]:
    """Return (cookie_name, jwt) pairs found in Set-Cookie."""
    out = []
    for name, val in resp.cookies.items():
        m = JWT_RE.search(val)
        if m:
            out.append((name, m.group(0)))
    # also scan raw header (httpx cookie jar can miss some)
    for raw in resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []:
        m = JWT_RE.search(raw)
        if m:
            cname = raw.split("=", 1)[0].strip()
            out.append((cname, m.group(0)))
    return out


def _discover_js_endpoints(client: httpx.Client, base: str, html: str, cap: int = 8) -> set[str]:
    paths: set[str] = set()
    bundles = re.findall(r'src="([^"]+\.js[^"]*)"', html)
    for b in bundles[:cap]:
        url = urljoin(base, b)
        try:
            js = client.get(url, timeout=12).text
        except Exception:  # noqa: BLE001
            continue
        for m in re.findall(r'["\'](/(?:api|auth|oauth|v\d)[a-zA-Z0-9_\-/]{0,60})["\']', js):
            paths.add(m)
    return paths


def acquire(base_url: str, client: httpx.Client, log=lambda *_: None,
            username: str | None = None, password: str | None = None,
            login_url: str | None = None, user_field: str = "username",
            pass_field: str = "password", crawl: bool = True) -> Acquired:
    base = _origin(base_url)
    acq = Acquired()

    # ---- 1) load app, grab cookie JWTs ---------------------------------- #
    try:
        r = client.get(base_url, headers={"User-Agent": _UA}, follow_redirects=True)
    except Exception as e:  # noqa: BLE001
        acq.notes.append(f"could not load {base_url}: {e}")
        return acq
    for cname, tok in _jwts_in_setcookie(r):
        log(f"[recon] JWT in cookie '{cname}' at {base_url}")
        acq.token, acq.cookie_name, acq.how = tok, cname, "cookie on landing page"

    endpoints = set(_TOKEN_ENDPOINTS)
    if crawl:
        endpoints |= _discover_js_endpoints(client, base, r.text)
        log(f"[recon] {len(endpoints)} candidate endpoints (incl. JS-discovered)")

    # ---- 2) probe endpoints for anonymous tokens ------------------------ #
    if not acq.token:
        for path in sorted(endpoints):
            url = urljoin(base + "/", path.lstrip("/"))
            for method in ("GET", "POST"):
                try:
                    rr = client.request(method, url, headers={"User-Agent": _UA},
                                        follow_redirects=True, timeout=12)
                except Exception:  # noqa: BLE001
                    continue
                # token in cookie or JSON body
                found = _jwts_in_setcookie(rr)
                if not found:
                    m = JWT_RE.search(rr.text[:100000])
                    if m:
                        found = [(_guess_cookie_name(rr), m.group(0))]
                if found:
                    acq.cookie_name, acq.token = found[0]
                    acq.how = f"{method} {path}"
                    log(f"[recon] anonymous JWT via {method} {path}")
                    break
            if acq.token:
                break

    # ---- 3) credentialed login ------------------------------------------ #
    if not acq.token and username and password:
        tok, cname = _try_login(client, base, username, password, login_url,
                                user_field, pass_field, log)
        if tok:
            acq.token, acq.cookie_name, acq.how = tok, cname, "credentialed login"

    if not acq.token:
        acq.notes.append("No JWT obtainable over HTTP (no cookie-JWT, no anonymous "
                         "token endpoint, no working login). If the app keeps its "
                         "token in browser localStorage, capture a logged-in request "
                         "and use `scan -r`, or supply --username/--password.")
        return acq

    # ---- 4) pick a protected endpoint for the differential oracle ------- #
    cookie_name = acq.cookie_name or "session"
    protected = _pick_protected(client, base, acq.token, cookie_name, endpoints, log)
    acq.target = TargetRequest(
        method="GET", url=protected,
        headers={"User-Agent": _UA},
        cookies={cookie_name: acq.token},
        token=acq.token, token_where=f"cookie {cookie_name}",
    )
    log(f"[recon] attack target: GET {protected} (cookie {cookie_name})")
    return acq


def _guess_cookie_name(resp: httpx.Response) -> str:
    for name in resp.cookies.keys():
        if any(h in name.lower() for h in _COOKIE_NAME_HINTS):
            return name
    return "session"


def _try_login(client, base, username, password, login_url, user_field, pass_field, log):
    """Discover a login form (or use login_url) and POST credentials."""
    targets = [login_url] if login_url else [urljoin(base + "/", p.lstrip("/"))
                                             for p in ("/login", "/api/login",
                                                       "/api/auth/login", "/signin")]
    for url in targets:
        if not url:
            continue
        data = {user_field: username, pass_field: password}
        # CSRF: pull a hidden csrf token if the GET form has one
        try:
            g = client.get(url, headers={"User-Agent": _UA})
            m = re.search(r'name="([^"]*csrf[^"]*)"[^>]*value="([^"]+)"', g.text, re.I)
            if m:
                data[m.group(1)] = m.group(2)
        except Exception:  # noqa: BLE001
            pass
        for send in ("data", "json"):
            try:
                kw = {send: data, "headers": {"User-Agent": _UA}, "follow_redirects": True}
                rr = client.post(url, **kw)
            except Exception:  # noqa: BLE001
                continue
            found = _jwts_in_setcookie(rr) or (
                [(_guess_cookie_name(rr), JWT_RE.search(rr.text).group(0))]
                if JWT_RE.search(rr.text or "") else [])
            if found:
                log(f"[recon] login OK at {url} ({send})")
                return found[0][1], found[0][0]
    return None, None


def _pick_protected(client, base, token, cookie_name, discovered, log):
    """Choose an endpoint whose response differs with vs without the token."""
    # CRITICAL: drop any session the jar picked up during acquisition, otherwise
    # the "without token" probe is silently still authenticated and nothing looks
    # auth-gated. We pass cookies explicitly below.
    client.cookies.clear()
    candidates = list(_PROTECTED_ENDPOINTS) + sorted(discovered)
    best = None
    for path in candidates:
        url = urljoin(base + "/", path.lstrip("/"))
        try:
            with_t = Sample.of(client.get(url, cookies={cookie_name: token},
                                          headers={"User-Agent": _UA}, follow_redirects=False))
            without = Sample.of(client.get(url, cookies={cookie_name: "invalid.invalid.invalid"},
                                           headers={"User-Agent": _UA}, follow_redirects=False))
        except Exception:  # noqa: BLE001
            continue
        # want: authed request succeeds AND differs from anon
        differs = (with_t.status != without.status or with_t.denied != without.denied
                   or abs(with_t.length - without.length) > 40)
        if with_t.status == 200 and differs:
            log(f"[recon] protected endpoint chosen: {path} "
                f"(auth {with_t.status}/{with_t.length} vs anon {without.status}/{without.length})")
            return url
        if differs and best is None:
            best = url
    # fallback: the origin itself
    return best or base + "/"
