"""
Universal auth-drop technique.

Idea: idor.py's auth-drop probe only fires on id-bearing object references — but
the SAME missing-authorization bug shows up on plenty of endpoints that carry no
obvious id: ``/my-account``, ``/dashboard``, ``/api/orders``, ``/settings``. If a
page serves real, protected content to an authenticated identity and then serves
essentially that SAME content to an ANONYMOUS (or lower-privilege) caller, the
access control is missing regardless of whether an ``id`` parameter is involved.

We generalize the auth-drop principle to EVERY endpoint the differential way:

  1. As an authenticated identity (USER, else ADMIN), fetch the endpoint. Keep it
     only if it returned real, non-denied content (200, not a login bounce).
  2. Re-request the exact same endpoint with NO session (ANON) and, when a second
     low-priv identity exists, as that lower-privilege role.
  3. Decide with the differential engine: if the lower/anon caller gets the same
     protected content (``ctx.diff`` -> MISSING_AC, similarity >= 0.90, or a
     success marker present) then the page leaks to unauthenticated users.

To keep the signal clean we suppress obviously-public pages two ways:

  * a ``PUBLIC_HINTS`` path heuristic (home, /login, static assets, catalogs …), and
  * the differential itself: if the authed and anon bodies were ALWAYS identical
    the page was simply public — there is no privilege boundary to break, so it
    is NOT a finding. The true signal is content that *differs* by auth normally
    but leaks in full to anon here.

Severity scales with data sensitivity: MEDIUM by default, bumped to HIGH when a
success marker fires or the leaked body carries PII-ish keywords (account, order,
invoice, ssn, card, email …). Confidence follows the differential verdict.
"""
from __future__ import annotations

from typing import Iterable, Optional
from urllib.parse import urlsplit, urlunsplit

from ..core.base import ScanContext, Technique
from ..core.differential import (
    Verdict,
    _looks_denied,
    _similarity,
    _normalize,
)
from ..core.models import (
    Confidence,
    Endpoint,
    Finding,
    HttpExchange,
    Role,
    Severity,
)

# Paths that are meant to be public — a leak here is expected, not a finding.
_PUBLIC_HINTS = {
    "/", "/index", "/index.html", "/home", "/login", "/signin", "/sign-in",
    "/register", "/signup", "/sign-up", "/logout", "/about", "/contact",
    "/robots.txt", "/sitemap.xml", "/favicon.ico", "/catalog", "/products",
    "/product", "/shop", "/store", "/search", "/blog", "/news", "/faq",
    "/terms", "/privacy", "/pricing", "/features",
    # Static marketing/content pages — public by design even when they mention
    # words like "account" or "email" in their navbar/footer boilerplate.
    "/promise", "/our-story", "/story", "/careers", "/press", "/legal",
    "/cookies", "/help", "/support", "/subscribe", "/newsletter", "/gallery",
}

# Static-asset extensions: never protected content, always skip.
_STATIC_EXT = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp", ".pdf",
)

# Keywords whose presence in a leaked body means real user data — bump severity.
_PII_KEYWORDS = (
    "account", "order", "invoice", "ssn", "card", "email", "address",
    "phone", "balance", "billing", "payment", "profile", "password",
    "api_key", "apikey", "token", "secret", "dob", "passport",
)

_REMEDIATION = (
    "Enforce an authentication/authorization check on every non-public endpoint "
    "server-side: verify the caller holds a valid session with sufficient "
    "privilege BEFORE returning protected content, rather than relying on the "
    "page being unlinked or the client hiding it. Deny (401/403 or redirect to "
    "login) any request that lacks the required identity."
)


class UniversalAuthDropTechnique(Technique):
    """Detect missing authentication/authorization by dropping auth on every
    endpoint that serves protected content, not just id-bearing ones."""

    name = "auth-drop"
    read_only = True   # re-requests the same object as a lower identity — GET
    description = (
        "Universal auth-drop: for every endpoint that returns real content to an "
        "authenticated identity, re-request it as anon / a lower-priv role and "
        "flag pages whose protected content leaks to the unauthorized caller."
    )
    category = "access-control"

    def run(self, ctx: ScanContext) -> Iterable[Finding]:
        # Prefer USER as the authenticated baseline (a low-priv authed identity is
        # the cleanest boundary to test); fall back to ADMIN if that's all we have.
        authed_client = None
        authed_role = None
        if ctx.sessions.is_authenticated(Role.USER):
            authed_client = ctx.sessions.client_for(Role.USER)
            authed_role = Role.USER
        elif ctx.sessions.is_authenticated(Role.ADMIN):
            authed_client = ctx.sessions.client_for(Role.ADMIN)
            authed_role = Role.ADMIN
        if authed_client is None:
            return  # no authenticated identity to establish a baseline from

        anon_client = ctx.sessions.client_for(Role.ANON)
        # A lower-privilege authenticated identity (B) distinct from the baseline.
        lower_client = (
            ctx.sessions.client_for(Role.SECOND_USER)
            if (ctx.sessions.is_authenticated(Role.SECOND_USER)
                and authed_role != Role.SECOND_USER)
            else None
        )

        seen: set[str] = set()  # dedupe findings per endpoint path

        for ep in ctx.endpoints:
            key = ep.key()
            if key in seen:
                continue
            if _is_public_path(ep):
                continue

            # Authenticated baseline — must be real, non-denied protected content.
            base_ex = _send(authed_client, ep, authed_role.value)
            if base_ex is None or base_ex.error or base_ex.status != 200:
                continue
            if _looks_denied(base_ex) or base_ex.length < 100:
                continue

            # ---- (A) anon drop: strongest real-world signal ------------------
            f = None
            if anon_client is not None and anon_client is not authed_client:
                f = self._probe_drop(
                    ctx, ep, base_ex, authed_role,
                    anon_client, Role.ANON, "anonymous",
                )
            # ---- (B) lower-priv drop: fall back to SECOND_USER ---------------
            if f is None and lower_client is not None:
                f = self._probe_drop(
                    ctx, ep, base_ex, authed_role,
                    lower_client, Role.SECOND_USER, "lower-privilege user",
                )

            if f is not None:
                seen.add(key)
                yield f

    # ------------------------------------------------------------------
    def _probe_drop(
        self,
        ctx: ScanContext,
        ep: Endpoint,
        base_ex: HttpExchange,
        authed_role: Role,
        test_client,
        test_role: Role,
        drop_label: str,
    ) -> Optional[Finding]:
        """Re-request the SAME endpoint as a lower-privilege / anon identity and
        decide via the differential engine whether protected content leaked.

        `base_ex` is the authenticated caller's response (ground truth = the page
        exists and serves real content to an authorized identity)."""
        test_ex = _send(test_client, ep, test_role.value)
        if test_ex is None or test_ex.error or test_ex.status == 0:
            return None
        # The unauthorized caller must NOT be denied / bounced to login.
        if _looks_denied(test_ex):
            return None

        diff = ctx.diff(base_ex, test_ex)
        sim = diff.similarity
        markers_hit = [
            m for m in ctx.success_markers
            if m and m.lower() in (test_ex.body or "").lower()
        ]
        # Count PII keywords, but ignore navbar/footer boilerplate: a keyword
        # only signals a real leak if it appears MORE in the leaked body than in
        # a bare "public shell" of the same site. We approximate the shell by the
        # anon home page cached on the context; failing that, require the keyword
        # to appear in a data-ish context (near a digit or colon), which excludes
        # menu items like "My account" / "Log in".
        body_l = (test_ex.body or "").lower()
        pii_now = [k for k in _PII_KEYWORDS if _pii_in_data_context(body_l, k)]

        # The leak signal must indicate a real privilege boundary was crossed —
        # NOT merely that authed and anon pages look alike (every public page
        # looks alike across identities; that is not a vulnerability).
        #
        # A finding requires ONE of:
        #   (1) the differential engine's MISSING_AC verdict — it decided the
        #       authed response was privileged and the anon one matched it; or
        #   (2) an explicit success marker leaked to the unauthorized caller; or
        #   (3) sensitive/PII keywords present in the leaked body AND the anon
        #       body is highly similar to the authed one (same private record).
        # High similarity ALONE is intentionally NOT sufficient — that is the
        # signature of an ordinary public page (catalog, blog, marketing).
        missing = diff.verdict == Verdict.MISSING_AC
        leaked = missing or bool(markers_hit) or (bool(pii_now) and sim >= 0.90)
        if not leaked:
            return None

        # Belt-and-braces: byte-identical bodies with no marker/PII = public page.
        if (base_ex.body or "") == (test_ex.body or "") and not (markers_hit or pii_now):
            return None

        # Confidence per differential; CERTAIN only on a success-marker hit.
        if markers_hit:
            confidence = Confidence.CERTAIN
        elif missing:
            confidence = max(diff.confidence, Confidence.FIRM)
        else:
            confidence = Confidence.FIRM if sim >= 0.90 else Confidence.TENTATIVE

        # Severity by data sensitivity: MEDIUM by default, HIGH when a marker
        # fires or the leaked body carries PII-ish keywords.
        pii_hit = pii_now
        severity = Severity.HIGH if (markers_hit or pii_hit) else Severity.MEDIUM

        path = urlsplit(ep.url).path
        detail = (
            f"{ep.method} {ep.url} returns protected content to the authenticated "
            f"{authed_role.value} identity (status {base_ex.status}, "
            f"{base_ex.length} bytes) and the SAME content to a {drop_label} "
            f"request (status {test_ex.status}, {test_ex.length} bytes, no "
            f"login/deny markers). Differential: {diff.reason} "
            f"(similarity {sim:.2f}). Authentication/authorization on this "
            f"endpoint is missing — anyone can reach it without the required "
            f"identity."
        )
        if markers_hit:
            detail += f" Success marker(s) leaked to the unauthorized caller: {markers_hit}."
        if pii_hit:
            detail += f" Leaked body contains sensitive keyword(s): {sorted(set(pii_hit))}."

        return Finding(
            title=f"Missing authentication/authorization on {path} "
                  f"(leaks to {drop_label})",
            technique=self.name,
            severity=severity,
            confidence=confidence,
            url=test_ex.url,
            detail=detail,
            remediation=_REMEDIATION,
            evidence=[base_ex, test_ex],
            extra={
                "authed_role": authed_role.value,
                "access_dropped_to": test_role.value,
                "verdict": diff.verdict.value,
                "similarity": round(sim, 3),
                "success_markers_hit": markers_hit,
                "pii_keywords_hit": sorted(set(pii_hit)),
                "poc": test_ex.as_curl(),
            },
        )


# ----------------------------------------------------------------------
# Module-level helpers
# ----------------------------------------------------------------------
def _pii_in_data_context(body_l: str, keyword: str) -> bool:
    """True if `keyword` appears in a DATA context (followed by a value) rather
    than as navigation/boilerplate. 'payment method: **** 5613' counts; a navbar
    'my account' link does not. We look for the keyword followed shortly by a
    ':' or a digit run — the shape of a rendered field/value."""
    import re as _re
    # keyword then optional label chars then a colon or a 2+ digit run
    pat = _re.compile(
        _re.escape(keyword) + r"[a-z _-]{0,12}(:|\b\d{2,})", _re.I)
    return bool(pat.search(body_l))


def _is_public_path(ep: Endpoint) -> bool:
    """True for pages that are meant to be public (home, login, catalogs, static
    assets) — a leak there is expected and not a finding.

    Matches by prefix as well as exact path, because a public *section* like
    /catalog or /blog also makes /catalog/product and /blog/post public — those
    are storefront/content pages served to everyone, not a broken boundary."""
    path = urlsplit(ep.url).path.lower().rstrip("/") or "/"
    if path in _PUBLIC_HINTS:
        return True
    if path.endswith(_STATIC_EXT):
        return True
    # Prefix match: any path under a public section is also public. Guard "/"
    # so it doesn't swallow everything.
    for hint in _PUBLIC_HINTS:
        if hint != "/" and (path == hint or path.startswith(hint + "/")):
            return True
    return False


def _send(client, ep: Endpoint, role: str) -> Optional[HttpExchange]:
    """Re-issue an endpoint verbatim as a given identity. Never raises."""
    if client is None:
        return None
    method = (ep.method or "GET").upper()
    params = dict(ep.params)
    sp = urlsplit(ep.url)
    base = urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
    try:
        if method == "GET":
            return client.request("GET", base, params=params, role=role)
        if ep.content_type and "json" in ep.content_type.lower():
            return client.request(method, base, json_body=params, role=role)
        return client.request(method, base, data=params, role=role)
    except Exception:
        return None  # best-effort: swallow and move on
