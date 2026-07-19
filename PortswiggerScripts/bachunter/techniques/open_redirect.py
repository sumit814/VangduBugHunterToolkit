"""
Open-redirect technique.

Not a classic "access control" bug, but it lives right next to it: a redirect
parameter (`?next=`, `?url=`, `redirect_uri`, …) that sends the user to an
attacker-controlled host. On its own it's usually MEDIUM, but it chains into the
high-impact stuff bachunter cares about — OAuth `redirect_uri` token theft and
full account takeover — so it earns its place in the toolkit. It's also the
single most-commonly-accepted class on real disclosure programs (e.g. Airship's
Hall of Fame), which is why real-target testing surfaced it as a gap.

Strategy (safe + deterministic):
  * For every endpoint parameter whose name looks like a redirect target — and
    for likely redirector paths (login/go/out/exit/away/link) — substitute a
    BENIGN canary host (an RFC-2606 `.example` domain we do not control and that
    cannot cause harm) using several well-known encoding bypasses.
  * If the response 3xx-redirects (Location header) to the canary host, that's a
    confirmed open redirect (CERTAIN). A canary appearing in a meta-refresh /
    JS `location` sink is a strong body-based signal (FIRM).

We never follow the redirect and never point at a real third party — the canary
is inert, so this is non-destructive and safe to run against production.
"""
from __future__ import annotations

import re
from typing import Iterable, Optional
from urllib.parse import urlsplit

from ..core.base import Technique, ScanContext
from ..core.models import (
    Confidence,
    Endpoint,
    Finding,
    HttpExchange,
    Role,
    Severity,
)


# Inert canary host (RFC 2606 reserved TLD — cannot resolve to anyone's asset).
_CANARY = "bachunter-canary.example"

# Parameter names that conventionally carry a redirect destination.
_REDIRECT_PARAMS = {
    "next", "url", "redirect", "redirect_uri", "redirect_url", "redirecturl",
    "return", "returnurl", "return_url", "returnto", "return_to", "goto",
    "dest", "destination", "continue", "target", "redir", "callback",
    "forward", "to", "out", "link", "checkout_url", "success_url", "back",
}

# Path tokens that hint an endpoint is a redirector even without an obvious param.
_REDIRECTOR_PATHS = ("login", "logout", "signin", "sign-in", "sso", "oauth",
                     "/go", "/out", "/exit", "/away", "/link", "/redirect",
                     "/r/", "return")

# Encoding bypasses for the canary destination. Each should, if the endpoint is
# vulnerable, land the browser on `_CANARY`.
def _payloads() -> list[str]:
    c = _CANARY
    return [
        f"https://{c}/",
        f"http://{c}/",
        f"//{c}/",            # protocol-relative
        f"https:/{c}/",       # missing a slash — many naive parsers accept it
        f"/\\{c}/",           # backslash trick (browsers treat \ as /)
        f"https://{c}%2f",    # trailing encoded slash
    ]


class OpenRedirectTechnique(Technique):
    """Detect parameter-based open redirects (and their OAuth/ATO chain risk)."""

    name = "open-redirect"
    read_only = True   # GET probes with a benign canary — non-mutating
    description = (
        "User-controlled redirect parameter that sends victims to an "
        "attacker-chosen host; chains into OAuth token theft / account takeover."
    )
    category = "redirect"

    def run(self, ctx: ScanContext) -> Iterable[Finding]:
        client = self._pick_client(ctx)
        if client is None:
            return
        seen: set[str] = set()
        for ep in ctx.endpoints:
            for param in self._candidate_params(ep):
                key = f"{ep.key()}|{param}"
                if key in seen:
                    continue
                seen.add(key)
                finding = self._probe(ctx, client, ep, param)
                if finding is not None:
                    yield finding

    # ------------------------------------------------------------------
    def _probe(self, ctx, client, ep: Endpoint, param: str) -> Optional[Finding]:
        for payload in _payloads():
            ex = self._fire(client, ep, param, payload)
            if ex is None:
                continue
            where = _redirects_to_canary(ex)
            if not where:
                continue
            confidence = Confidence.CERTAIN if where == "header" else Confidence.FIRM
            path = urlsplit(ep.url).path
            return Finding(
                title=f"Open redirect via '{param}' on {path}",
                technique=self.name,
                severity=Severity.MEDIUM,
                confidence=confidence,
                url=ep.url,
                detail=(
                    f"The '{param}' parameter of {ep.method} {path} controls the "
                    f"redirect destination. Supplying '{payload}' caused the "
                    f"application to redirect to the external host "
                    f"'{_CANARY}' ({'Location header' if where=='header' else 'client-side sink'}). "
                    f"An attacker can craft a link on this trusted domain that "
                    f"silently sends victims to a malicious site (phishing), and "
                    f"if this parameter is reused as an OAuth 'redirect_uri' it "
                    f"can leak auth codes/tokens and lead to account takeover."
                ),
                remediation=(
                    "Do not redirect to user-supplied absolute/inferred URLs. "
                    "Allow only relative paths, or validate the destination "
                    "against a strict server-side allowlist of hosts. Reject "
                    "protocol-relative ('//host') and backslash-obfuscated values."
                ),
                evidence=[ex],
                extra={
                    "param": param,
                    "payload": payload,
                    "signal": where,
                    "location": ex.response_headers.get("Location", ""),
                    "poc": ex.as_curl(),
                },
            )
        return None

    # ------------------------------------------------------------------
    def _candidate_params(self, ep: Endpoint) -> list[str]:
        params = []
        # 1) existing params whose name looks like a redirect target
        for name in ep.params:
            if name.lower() in _REDIRECT_PARAMS:
                params.append(name)
        # 2) redirector-looking paths: probe the common redirect param names even
        #    if they weren't observed (login ?next=, /go ?url=, etc.)
        path_l = urlsplit(ep.url).path.lower()
        if any(tok in path_l for tok in _REDIRECTOR_PATHS):
            for guess in ("next", "url", "redirect", "returnUrl", "redirect_uri"):
                if guess not in ep.params and guess not in params:
                    params.append(guess)
        return params

    @staticmethod
    def _pick_client(ctx: ScanContext):
        # Open redirects are usually reachable unauthenticated; prefer an authed
        # user session if present (some redirects only fire post-login), else anon.
        for role in (Role.USER, Role.ANON):
            c = ctx.sessions.client_for(role)
            if c is not None:
                return c
        return None

    @staticmethod
    def _fire(client, ep: Endpoint, param: str, payload: str) -> Optional[HttpExchange]:
        method = (ep.method or "GET").upper()
        merged = dict(ep.params)
        merged[param] = payload
        kwargs: dict = {"allow_redirects": False, "role": "open-redirect-probe"}
        if method == "GET":
            kwargs["params"] = merged
        else:
            kwargs["data"] = merged
        try:
            return client.request(method, ep.url, **kwargs)
        except Exception:
            return None


# ----------------------------------------------------------------------
# Detection helper
# ----------------------------------------------------------------------
_BODY_SINK_RE = re.compile(
    r"(?:http-equiv=['\"]?refresh['\"]?[^>]*url=|location(?:\.href)?\s*=\s*['\"])"
    r"\s*(https?:)?/+\\?" + re.escape(_CANARY),
    re.I,
)


def _redirects_to_canary(ex: HttpExchange) -> Optional[str]:
    """Return 'header' / 'body' if the response redirects to the canary, else None."""
    if ex is None or ex.error:
        return None
    loc = ex.response_headers.get("Location", "") or ex.response_headers.get("location", "")
    if loc and _points_at_canary(loc):
        return "header"
    # Some apps redirect client-side (meta refresh / JS) rather than via 3xx.
    if ex.body and _BODY_SINK_RE.search(ex.body):
        return "body"
    return None


def _points_at_canary(location: str) -> bool:
    norm = location.strip().replace("\\", "/")
    # Proper parse first (handles https://canary/, //canary/).
    try:
        host = (urlsplit(norm).hostname or "").lower()
    except Exception:
        host = ""
    if host == _CANARY:
        return True
    # Tolerate malformed forms like "https:/canary/" that skip a slash.
    return bool(re.match(rf"^\s*(https?:)?/+{re.escape(_CANARY)}(?:[/:?#]|$)", norm, re.I))
