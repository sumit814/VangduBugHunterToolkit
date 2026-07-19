"""
Header-based access-control bypass.

Some apps enforce admin-only access at a front-end proxy (by URL or by source
IP) while the back-end trusts headers the proxy is supposed to strip. If a
low-privilege / anonymous identity can smuggle one of those headers and reach
privileged content, access control is effectively missing.

Strategy (best-effort, differential-driven):
  1. Use the ADMIN session as ground truth for each privileged endpoint.
  2. Confirm the endpoint is actually DENIED to USER/ANON (otherwise there is
     nothing to bypass — that would be an IDOR, not a header bypass).
  3. Re-fire the denied request with spoofed routing/identity headers, one at a
     time and in a couple of combos, then diff each attempt against the ADMIN
     baseline. A MISSING_AC verdict (or a success-marker hit) means the header
     bypassed the control.

The Referer probe lives here only as one of several header signals; a dedicated
Referer-bypass module covers that vector in depth.
"""
from __future__ import annotations

from typing import Callable, Iterable, Optional
from urllib.parse import urlsplit

from ..core.base import ScanContext, Technique
from ..core.differential import Verdict, _looks_denied
from ..core.models import Confidence, Endpoint, Finding, HttpExchange, Role, Severity


# Low-priv identities we attempt to elevate, in order of preference.
_TEST_ROLES = (Role.USER, Role.ANON)
_LOCAL_IP = "127.0.0.1"
_LOCAL_HOST = "localhost"


class HeaderBypassTechnique(Technique):
    """Probe for URL-override / source-IP-trust header bypasses of access control."""

    name = "header-bypass"
    read_only = True   # GET with routing headers — non-mutating
    description = (
        "Retries admin-only endpoints that are denied to low-priv/anon identities "
        "with URL-override and trusted-source-IP headers (X-Original-URL, "
        "X-Forwarded-For, X-Custom-IP-Authorization, Referer, ...) and flags any "
        "header that reaches privileged content."
    )
    category = "access-control"

    def run(self, ctx: ScanContext) -> Iterable[Finding]:
        admin_client = ctx.sessions.client_for(Role.ADMIN)
        if admin_client is None or not ctx.sessions.is_authenticated(Role.ADMIN):
            return  # no privileged ground truth → this technique can't reason

        present = set(ctx.roles_present())
        test_roles = [r for r in _TEST_ROLES if r in present]
        if not test_roles:
            return

        for ep in ctx.endpoints:
            # Establish the privileged baseline once per endpoint.
            admin_ex = self._fire(admin_client, ep, ep.url, None, Role.ADMIN)
            if admin_ex is None or _looks_denied(admin_ex):
                # Endpoint isn't a usable oracle for ADMIN → skip.
                continue

            for role in test_roles:
                yield from self._probe_role(ctx, ep, admin_ex, role)

    # ------------------------------------------------------------------ helpers
    def _probe_role(
        self,
        ctx: ScanContext,
        ep: Endpoint,
        admin_ex: HttpExchange,
        role: Role,
    ) -> Iterable[Finding]:
        client = ctx.sessions.client_for(role)
        if client is None:
            return

        # The plain low-priv request MUST be denied for a bypass to be meaningful.
        baseline = self._fire(client, ep, ep.url, None, role)
        if baseline is None:
            return
        normal_diff = ctx.diff(admin_ex, baseline)
        denied = _looks_denied(baseline) or normal_diff.verdict == Verdict.ENFORCED
        if not denied:
            # Already reachable (or inconclusive) without any header trick →
            # nothing for THIS technique to prove; another module owns that case.
            return

        sp = urlsplit(ep.url)
        path = sp.path + (("?" + sp.query) if sp.query else "")
        admin_url = ep.url
        root_url = f"{sp.scheme}://{sp.netloc}/"

        for label, target_url, headers in self._probes(path, admin_url, root_url):
            attempt = self._fire(client, ep, target_url, headers, role)
            if attempt is None:
                continue
            diff = ctx.diff(admin_ex, attempt)
            if diff.verdict != Verdict.MISSING_AC:
                continue

            # A header reached privileged content. Confidence comes from the diff
            # engine (CERTAIN on a success-marker hit / unambiguous match).
            conf = diff.confidence
            yield Finding(
                title=f"Access-control bypass via '{label}' header",
                technique=self.name,
                severity=Severity.HIGH,
                confidence=conf,
                url=ep.url,
                detail=(
                    f"{role.value!r} is denied {ep.method} {ep.url} normally "
                    f"(status={baseline.status}), but adding the {label} header "
                    f"reached the same privileged content the ADMIN baseline returns. "
                    f"{diff.reason}"
                ),
                remediation=(
                    "Enforce authorization at the application layer for every "
                    "request, independent of front-end routing. Strip client-"
                    "supplied X-Original-URL / X-Rewrite-URL / X-Forwarded-* / "
                    "X-Custom-IP-Authorization / Referer trust at the edge and "
                    "never use them for access decisions."
                ),
                evidence=[admin_ex, baseline, attempt],
                extra={
                    "bypass_header": label,
                    "headers_sent": headers or {},
                    "request_url": target_url,
                    "role": role.value,
                    "baseline_status": baseline.status,
                    "bypassed_status": attempt.status,
                    "similarity_to_admin": round(diff.similarity, 3),
                },
            )
            # One confirmed bypass per (endpoint, role) is enough signal.
            return

    def _probes(
        self, path: str, admin_url: str, root_url: str
    ) -> list[tuple[str, str, dict[str, str]]]:
        """Build (label, request_url, headers) tuples: singles then combos.

        URL-override headers are sent to '/' with the privileged path in the
        header value; the rest re-target the original URL with spoofed identity.
        """
        ip_headers = {
            "X-Forwarded-For": _LOCAL_IP,
            "X-Custom-IP-Authorization": _LOCAL_IP,
            "X-Originating-IP": _LOCAL_IP,
            "X-Remote-Addr": _LOCAL_IP,
        }
        probes: list[tuple[str, str, dict[str, str]]] = [
            # URL-override family — front-end sees '/', back-end serves the path.
            ("X-Original-URL", root_url, {"X-Original-URL": path}),
            ("X-Rewrite-URL", root_url, {"X-Rewrite-URL": path}),
            # Source-IP-trust family — pretend the request is local/trusted.
            ("X-Forwarded-For", admin_url, {"X-Forwarded-For": _LOCAL_IP}),
            ("X-Forwarded-Host", admin_url, {"X-Forwarded-Host": _LOCAL_HOST}),
            ("X-Custom-IP-Authorization", admin_url, {"X-Custom-IP-Authorization": _LOCAL_IP}),
            ("X-Originating-IP", admin_url, {"X-Originating-IP": _LOCAL_IP}),
            ("X-Remote-Addr", admin_url, {"X-Remote-Addr": _LOCAL_IP}),
            # Referer probe (covered in depth by the dedicated module).
            ("Referer", admin_url, {"Referer": admin_url}),
        ]
        # Combos — proxies often check several headers; spray them together.
        probes.append(("X-Forwarded-For+X-Forwarded-Host", admin_url, {
            "X-Forwarded-For": _LOCAL_IP, "X-Forwarded-Host": _LOCAL_HOST,
        }))
        probes.append(("all-source-ip-headers", admin_url, dict(ip_headers)))
        probes.append(("X-Original-URL+source-ip", root_url, {
            "X-Original-URL": path, **ip_headers,
        }))
        return probes

    def _fire(
        self,
        client,
        ep: Endpoint,
        url: str,
        headers: Optional[dict[str, str]],
        role: Role,
    ) -> Optional[HttpExchange]:
        """Fire one request, mirroring the endpoint's verb/params/body. Never
        raises — returns None on a hard failure so the scan keeps going."""
        try:
            kwargs: dict = {"role": role.value}
            if headers:
                kwargs["headers"] = headers
            if ep.params:
                kwargs["params"] = ep.params
            if ep.body is not None:
                kwargs["data"] = ep.body
            ex = client.request(ep.method or "GET", url, **kwargs)
            if ex.error:
                return None
            return ex
        except Exception:  # noqa: BLE001 — best-effort coverage, never break the run
            return None
